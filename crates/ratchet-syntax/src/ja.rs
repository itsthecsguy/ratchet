//! Japanese guidance sentences: which ones state a rule. Japanese writes no
//! spaces between words and puts the verb last, so the English word lists
//! see nothing; here markers are substrings and the sentence ending
//! (「〜しない」「〜すること」) carries the instruction.

/// Markers that make a sentence an absolute rule wherever they stand
/// (always, never, must, forbidden, required).
const ABSOLUTE_MARKERS: &[&str] = &[
    // Not bare 「絶対」: 「絶対パス」 is an absolute path.
    "必ず", "常に", "絶対に", "決して", "一切", "禁止", "厳禁", "必須", "てはいけない", "ではいけない", "てはならない",
    "ではならない", "てはだめ", "ちゃだめ", "なければならない", "なくてはならない", "ねばならない", "ないといけない", "ないとだめ", "ないとダメ", "なきゃだめ", "なきゃダメ",
    "ないでください", "べからず", "てはいけません", "てはなりません", "なければなりません", "不可",
    // Spoken and kanji spellings: 「しちゃダメ」「しなければだめ」「しないで下さい」.
    "てはダメ", "ちゃダメ", "じゃだめ", "じゃダメ", "ではだめ", "ではダメ", "ではいけません", "ではなりません", "なければだめ", "なければダメ", "ないで下さい", "禁物", "べきではない",
    "べきでない",
];

/// 「不可」 inside a longer word: 不可欠 (essential), 不可能 (impossible).
const NOT_FUKA: &[char] = &['欠', '能', '逆', '避', '視', '解', '思', '変', '分', '抗', '侵'];

/// Words that soften a rule: "if possible", "preferably", "as a rule".
const HEDGE_MARKERS: &[&str] = &[
    "なるべく", "できるだけ", "出来るだけ", "できれば", "可能なら", "可能であれば", "推奨", "望ましい", "ほうがよい",
    "方がよい", "ほうが良い", "方が良い", "ほうがいい", "方がいい", "原則", "基本的に", "べき", "なるたけ",
];

/// Connectives that end a condition or reason clause: a marker before one
/// of them belongs to that clause, not to the instruction
/// (「必ず通る経路なら省く」).
const CONDITION_ENDS: &[&str] = &[
    "なら", "場合", "ときは", "ときに", "とき、", "時は", "際は", "際に", "れば", "たら", "ので", "ため", "けれど", "のに",
];

/// Negative endings that state a fact, not an instruction: 「できない」
/// (cannot), 「いない」 (is not), 「しかない」 (only), 「かもしれない」.
const DESCRIPTIVE_NEGATIVES: &[&str] = &[
    "できない", "出来ない", "いない", "しかない", "ではない", "でない", "じゃない", "がない", "もない", "はない", "しれない", "限らない",
    "にならない", "切れない", "きれない", "かねない", "得ない", "されない", "られない", "わからない", "分からない", "できません",
    "出来ません", "ありません", "いません", "されません", "られません", "しれません", "限りません", "わかりません", "分かりません",
    "構わない", "かまわない", "差し支えない", "さしつかえない",
];

/// Verbs whose subject is not the reader: 「値は変わらない」「Windows では
/// 動作しない」 state a fact. A prohibition needs a verb the reader does on
/// purpose. Stems before 「ない」 (and 「ません」 for the する verbs).
const NON_VOLITIONAL: &[&str] = &[
    "要ら", "いら", "変わら", "残ら", "動か", "通ら", "起き", "効か", "足り", "壊れ", "消え", "落ち", "止まら", "終わら",
    "間に合わ", "動作し", "存在し", "一致し", "発生し", "成功し", "失敗し", "変化し", "対応し", "該当し", "依存し", "影響し",
    "機能し", "反応し", "完了し",
];

/// The dictionary forms of [`NON_VOLITIONAL`]: 「失敗する」 after 「〜せず」
/// says what happens, not what to do.
const NON_VOLITIONAL_DICT: &[&str] = &[
    "要る", "変わる", "残る", "動く", "通る", "起きる", "効く", "足りる", "壊れる", "消える", "落ちる", "止まる", "終わる",
    "間に合う", "動作する", "存在する", "一致する", "発生する", "成功する", "失敗する", "変化する", "対応する", "該当する",
    "依存する", "影響する", "機能する", "反応する", "完了する",
];

/// Endings that put the whole sentence out of the reader's hands: a
/// negation over its scope (「必ずしも〜とは限らない」「常に〜わけではない」),
/// a guess, hearsay, or the past (「以前は必ず確認していた」).
const NOT_AN_INSTRUCTION: &[&str] = &[
    "わけではない", "わけじゃない", "わけではありません", "とは限らない", "とは限りません", "とは言えない", "とはいえない",
    "とは言えません", "必要はない", "必要はありません", "必要ない", "だろう", "でしょう", "らしい", "ようだ", "そうだ", "た",
    "だった", "でした",
];

/// The first half of an obligation (「使わなければならない」「使わないと
/// いけない」): the 「ない」 or 「ません」 after it means "must", not "must not".
const OBLIGATIONS: &[&str] = &[
    "なければなら", "なければなり", "なければいけ", "なくてはなら", "なくてはなり", "なくてはいけ", "なくちゃなら",
    "なくちゃいけ", "なきゃなら", "なきゃいけ", "ねばなら", "ねばなり", "ないといけ", "ないとなら", "ないとなり",
];

/// What follows a marker that is named, not used: 「見出しには 禁止 と書く」.
const QUOTATIVES: &[&str] = &["と書", "という", "と呼", "と表示", "と記", "と入力", "と出"];

/// Kana before 「ない」 in the negative of a verb (書かない, しない, 使わない).
const NEGATIVE_STEMS: &str = "わかがさしたなばまらせけめれべねえへてで";

/// Kana that end the dictionary form of a verb (する, 書く, 使う).
const DICTIONARY_ENDS: &str = "うくぐすつぬぶむる";

fn is_japanese_char(c: char) -> bool {
    matches!(c, '\u{3040}'..='\u{30ff}' | '\u{4e00}'..='\u{9fff}')
}

/// Does the text contain Japanese (kana or CJK ideographs)?
pub fn is_japanese(text: &str) -> bool {
    !text.is_ascii() && text.chars().any(is_japanese_char)
}

/// Is `sentence` written in Japanese? Japanese puts the verb last, so the
/// ending decides. Both must hold: the last character (ignoring code spans
/// and parenthesized asides) is kana or kanji, and the sentence either
/// contains hiragana (the particles and verb endings) or contains no
/// English words (「`eval` 禁止」). 「この変数は never 型を返す」 and
/// 「git reset HEAD を禁止」 are Japanese; "Never translate 「設定画面」." and
/// "Never translate 設定画面." are English.
pub fn is_japanese_sentence(sentence: &str) -> bool {
    let prose: String = sentence.split('`').step_by(2).collect();
    let Some(last) = core(&prose).chars().next_back() else { return false };
    let hiragana = prose.chars().any(|c| matches!(c, '\u{3040}'..='\u{309f}'));
    let english = prose.split(|c: char| !c.is_ascii_alphabetic()).any(|w| !w.is_empty());
    is_japanese_char(last) && (hiragana || !english)
}

/// `sentence` without what trails its predicate: closing punctuation,
/// emphasis, spaces, and parenthesized asides (「〜しない（理由: …）。」).
/// A closing 」 stays: a sentence ending in a quotation (悪い例：「〜する」)
/// ends in someone else's words.
fn core(sentence: &str) -> &str {
    let mut s = sentence;
    loop {
        let before = s;
        s = s.trim_end_matches(|c: char| c.is_whitespace() || "。．.、,！!*_】:：".contains(c));
        for (open, close) in [('（', '）'), ('(', ')')] {
            if s.ends_with(close) {
                // The matching opener of the last group.
                let mut depth = 0usize;
                for (i, c) in s.char_indices().rev() {
                    if c == close {
                        depth += 1;
                    } else if c == open {
                        depth -= 1;
                        if depth == 0 {
                            s = &s[..i];
                            break;
                        }
                    }
                }
            }
        }
        if s.len() == before.len() {
            return s;
        }
    }
}

/// The char before the last `suffix.chars().count()` chars of `s`.
fn char_before(s: &str, suffix: &str) -> Option<char> {
    s.strip_suffix(suffix)?.chars().next_back()
}

/// Does `core` end in a prohibition or an obligation: 「〜しない」
/// 「〜しないこと」「〜すること」「〜するな」「〜しません」? Returns the byte
/// offset of the ending and the ending.
fn rule_ending(core: &str) -> Option<(usize, &'static str)> {
    if let Some(before) = core.strip_suffix("こと") {
        // 「〜すること」, or 「〜しないこと」 but not 「少ないこと」「できないこと」.
        let stem = before.chars().next_back();
        let negative = before.ends_with("ない") && char_before(before, "ない").is_some_and(|c| NEGATIVE_STEMS.contains(c));
        let dictionary = stem.is_some_and(|c| DICTIONARY_ENDS.contains(c)) && !before.ends_with("いう");
        if (dictionary || negative) && !descriptive(before) {
            return Some((before.len(), "こと"));
        }
    }
    for ending in ["ないで", "ないように", "ないでおく"] {
        if core.ends_with(ending) {
            return Some((core.len() - ending.len(), ending));
        }
    }
    if core.ends_with("ません") && !descriptive(core) {
        return Some((core.len() - "ません".len(), "ません"));
    }
    if let Some(stem) = char_before(core, "ない") {
        if NEGATIVE_STEMS.contains(stem) && !descriptive(core) {
            return Some((core.len() - "ない".len(), "ない"));
        }
    }
    // 「〜するな」: the prohibitive, not 「〜ような」「〜そうな」.
    if let Some(stem) = char_before(core, "な") {
        if DICTIONARY_ENDS.contains(stem) && !core.ends_with("ような") && !core.ends_with("そうな") {
            return Some((core.len() - "な".len(), "な"));
        }
    }
    None
}

/// Does `core` end in a plain instruction: the dictionary form of a verb
/// (「〜する」「〜書く」) or a request (「〜してください」)? States of
/// being (「ある」「いる」「できる」「なる」) are descriptions.
fn plain_ending(core: &str) -> bool {
    if core.ends_with("ください") || core.ends_with("下さい") {
        return true;
    }
    // The polite form 「〜します」 of a procedure.
    if core.ends_with("ます") {
        let descriptive_imasu = core.ends_with("います")
            && char_before(core, "います").is_none_or(|c| !('\u{4e00}'..='\u{9fff}').contains(&c));
        return !descriptive_imasu
            && !["あります", "できます", "なります", "されます", "られます"].iter().any(|d| core.ends_with(d));
    }
    let Some(last) = core.chars().next_back() else { return false };
    DICTIONARY_ENDS.contains(last) && !["ある", "いる", "できる", "出来る", "なる", "される", "られる", "という", "いう"].iter().any(|d| core.ends_with(d))
}

/// Inside 「」, 『』 or a double quote at byte `at`: the text names or
/// quotes something (「禁止」というラベル), the skill does not say it.
fn quoted_at(sentence: &str, at: usize) -> bool {
    let before = &sentence[..at];
    let count = |c: char| before.matches(c).count();
    count('「') > count('」') || count('『') > count('』') || before.matches('"').count() % 2 == 1 || count('“') > count('”')
}

/// Is this a question or a short label (「禁止:」「**必須**」), not a sentence?
/// A masked code span (a run of spaces) counts as a word: 「`eval` は不可」
/// is a sentence.
fn not_a_sentence(sentence: &str, core: &str) -> bool {
    let chars = core.chars().filter(|c| !c.is_ascii_punctuation() && !c.is_whitespace()).count();
    let n = chars + core.split(|c: char| !c.is_whitespace()).filter(|s| !s.is_empty()).count();
    core.ends_with(['？', '?', 'か']) || sentence.trim_end().trim_end_matches(['*', '_']).ends_with([':', '：']) && n <= 8 || n <= 3
}

/// Is `marker`, followed by `after`, a rule in text without kana? Such text
/// may be Chinese, where 不可 also begins 不可变 (immutable), 不可用
/// (unavailable) and 不可复制 (cannot be copied), and 一切 is "everything".
/// 「使用不可。」 ends its clause with it in both languages.
fn marks_without_kana(marker: &str, after: &str) -> bool {
    match marker {
        "不可" => after.chars().next().is_none_or(|c| !is_japanese_char(c)),
        "一切" => false,
        _ => true,
    }
}

/// The first absolute marker of `core` that is the skill's own word: not
/// negated (「禁止ではなく」), not part of a longer word (「不可欠」), not
/// quoted, not inside a condition clause. Every occurrence is tried.
fn absolute_marker(core: &str) -> Option<(usize, &'static str)> {
    let kana = core.chars().any(|c| matches!(c, '\u{3040}'..='\u{30ff}'));
    let own = |at: usize, marker: &str| {
        let after = &core[at + marker.len()..];
        if !kana && !marks_without_kana(marker, after) {
            return false;
        }
        let negated = after.starts_with("ではな")
            || after.starts_with("でな")
            || after.starts_with("じゃな")
            || (marker == "不可" && after.starts_with(NOT_FUKA))
            // 「必ずしも」: not necessarily.
            || (marker == "必ず" && after.starts_with("しも"))
            || QUOTATIVES.iter().any(|q| after.trim_start().starts_with(q));
        // The condition must close the marker's own clause: 「必ず通る経路なら省く」,
        // not 「禁止とし、必要な場合は…」 or 「必ず再現させるための…」.
        let clause = after.split(['、', '，']).next().unwrap_or(after);
        let conditional = CONDITION_ENDS.iter().any(|c| clause.match_indices(c).any(|(i, _)| !clause[i..].starts_with("ための")))
            // 「禁止されていても、」「絶対に通るから、」: only before a comma, since
            // 「main から切る」 is "from".
            || (clause.len() < after.len() && ["ても", "でも", "から"].iter().any(|e| clause.ends_with(e)));
        !negated && !conditional && !quoted_at(core, at)
    };
    ABSOLUTE_MARKERS
        .iter()
        .filter_map(|marker| core.match_indices(marker).find(|(at, _)| own(*at, marker)).map(|(at, _)| (at, *marker)))
        .min_by_key(|(at, _)| *at)
}

/// The first marker of `sentence` that makes it an absolute Japanese rule:
/// `(byte offset, marker)`. An ending (「〜しない」) counts as the marker
/// 「ない」/「こと」; a sentence written all in bold (`**…する**`) counts as
/// shouted. Hedged sentences (「なるべく」) are not absolute. `sentence` has
/// its code spans masked.
pub fn find_absolute(sentence: &str) -> Option<(usize, &'static str)> {
    if !is_japanese(sentence) {
        return None;
    }
    let core = core(sentence);
    if not_a_sentence(sentence, core) || hedged(core) || NOT_AN_INSTRUCTION.iter().any(|e| core.ends_with(e)) {
        return None;
    }
    if let Some(found) = absolute_marker(core) {
        return Some(found);
    }
    if let Some((at, ending)) = rule_ending(core) {
        return (!quoted_at(core, at)).then_some((at, ending));
    }
    let instruction = plain_ending(core) || core.ends_with("だけ");
    if let Some(at) = negative_continuative(core).filter(|_| instruction) {
        return Some((at, "ず"));
    }
    // A bold instruction: 「**〜する。**」「**〜する**（補足）」「**〜する**: 詳細」.
    let bold = sentence.trim_start().strip_prefix("**").and_then(|rest| rest.split_once("**")).map(|(inner, _)| inner);
    if bold.is_some_and(|inner| plain_ending(self::core(inner))) {
        return Some((sentence.find("**").unwrap_or(0), "**"));
    }
    // 「〜する（手元の設定を前提にしない）」: a prohibition in an aside.
    asides(sentence).into_iter().filter(|(at, _)| !quoted_at(sentence, *at)).find_map(|(at, aside)| {
        let (end, marker) = find_absolute(aside)?;
        // Not 「測れない」「読めない」: in an aside the potential form describes.
        let proper = marker != "ない" || aside[..end].chars().next_back().is_some_and(|c| ASIDE_STEMS.contains(c));
        proper.then_some((at + end, marker))
    })
}

/// Kana before 「ない」 in an aside that reads as a prohibition: the
/// negative proper (使わない, しない), not the potential (測れない).
const ASIDE_STEMS: &str = "わかがさしたなばまら";

/// Words ending in ず that are not 「〜せず」 (without doing).
const NOT_NEGATIVE_ZU: &[&str] = &[
    "必ず", "まず", "よらず", "関わらず", "かかわらず", "限らず", "問わず", "思わず", "知らず", "わからず", "分からず",
    "絶えず", "とりあえず", "相変わらず", "少なからず", "たまらず", "残らず", "意図せず", "期せず",
];

/// 「`add -A` せず、自分の編集だけ add する」: a negative continuative
/// (〜せず、〜ずに) before an instruction says "do not". Byte offset of
/// the ず.
fn negative_continuative(core: &str) -> Option<usize> {
    core.match_indices('ず').find_map(|(at, zu)| {
        let stem = core[..at].chars().next_back()?;
        // Mid-sentence only (a final 「〜ず」 is not followed by an
        // instruction), and not 「少しずつ」「わずか」.
        let next = core[at + zu.len()..].chars().next();
        let joins = next.is_some_and(|c| c != 'つ' && c != 'か');
        let word = &core[..at + zu.len()];
        let ok = joins && NEGATIVE_STEMS.contains(stem) && !NOT_NEGATIVE_ZU.iter().any(|w| word.ends_with(w)) && !quoted_at(core, at);
        ok.then_some(at)
    })
}

/// The top-level parenthesized asides of `s`: (byte offset, content).
fn asides(s: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match c {
            '（' | '(' => {
                if depth == 0 {
                    start = i + c.len_utf8();
                }
                depth += 1;
            }
            '）' | ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push((start, &s[start..i]));
                }
            }
            _ => {}
        }
    }
    out
}


/// Endings that forbid what stands before them, longest first at each
/// position: 「〜てはいけない」「〜しちゃダメ」「〜しない」「〜せず」
/// 「〜しません」「〜するな」「〜は禁止」「〜 → NG」.
const PROHIBITIVES: &[&str] = &[
    "てはいけません", "てはなりません", "てはいけない", "てはならない", "ではいけません", "ではなりません", "ではいけない", "ではならない", "てはだめ", "てはダメ", "ではだめ", "ではダメ",
    "ちゃいけない", "じゃいけない", "ちゃだめ", "ちゃダメ", "じゃだめ", "じゃダメ", "べきではない", "べきでない", "ません", "ない",
    "ず", "禁止", "厳禁", "不可", "NG", "ダメ", "だめ", "な",
];

/// 「避ける」「控える」: a soft prohibition, as English `avoid`.
const AVOIDS: &[&str] = &["避け", "控え"];

/// Conditional clause markers preceding an instruction in the same sentence
/// (`〜場合は`, `〜ときは`, `〜時は`, `〜なら`, `〜れば`, `〜たら`).
const PRECEDING_CONDITIONALS: &[&str] = &[
    "場合は", "場合に", "場合、", "場合,", "ときは", "ときに", "とき、", "とき,", "時は", "時に", "時、", "時,",
    "ならば", "なら", "すれば", "あれば", "いれば", "なければ", "ければ", "たら",
];

/// What may follow a prohibitive ending for it to forbid: the end of the
/// sentence, a punctuation mark, or a prohibitive form (「〜しないこと」
/// 「〜しないでください」「〜しないように」). Anything else makes the
/// negation part of a larger phrase: a noun modifier (「使わない理由」), a
/// condition (「使わない場合」), a double negative (「使わないとダメ」
/// 「使わないわけにはいかない」), a guess or hearsay (「使わないだろう」
/// 「禁止らしい」), a question (「使わないか」), or 「不可欠」. `zu`: the ending
/// is 「ず」, which an instruction follows (「使わず `pnpm` を使う」). `soft`
/// also takes advice (「使わないほうがよい」), as English `avoid` does.
pub fn forbids_before(rest: &str, zu: bool, soft: bool) -> bool {
    let rest = rest.trim_start_matches([' ', '*', '_']);
    if zu {
        // Not 「使わずとも」「使わずに済む」.
        return !rest.starts_with("とも") && !rest.starts_with("に済");
    }
    if let Some(after) = rest.strip_prefix('で') {
        // 「ないでください」「ないでおく」「禁止です」「ないでほしい」, not 「ないでいい」「ないでも
        // 構わない」「禁止ではない」「禁止でない」「禁止でした」「禁止でしょう」.
        if let Some(q) = after.strip_prefix("ください").or_else(|| after.strip_prefix("下さい")) {
            let tail = q.trim_start_matches([' ', '　', '*', '_', '、', '，', ',']);
            return !QUOTATIVES.iter().any(|w| tail.starts_with(w));
        }
        return after.is_empty()
            || after.starts_with("ほしい")
            || after.starts_with("欲しい")
            || after.starts_with(['く', '下', 'お', '。', '、', '！', '!'])
            || (after.starts_with('す') && !after.starts_with("すか"));
    }
    if let Some(after) = rest.strip_prefix("こと") {
        return !["はな", "もな", "がな", "はあり", "ではな", "じゃな"].iter().any(|w| after.starts_with(w));
    }
    if let Some(after) = rest.strip_prefix("されて") {
        return !after.contains("いな") && !after.contains("いません");
    }
    let after_punct = rest.trim_start_matches([' ', '*', '_', '、', '，', ',']);
    if QUOTATIVES.iter().any(|w| after_punct.starts_with(w)) {
        return false;
    }
    rest.is_empty()
        || rest.starts_with(['。', '．', '.', '！', '!', '、', '，', ',', '（', '(', '）', ')', ':', '：', '\n'])
        || ["ように", "ようお願", "し、", "し,", "とし", "とする"].iter().any(|w| rest.starts_with(w))
        || (soft && ["ほうが", "方が"].iter().any(|w| rest.starts_with(w)))
}

/// Does the negation that ends `s` state a fact (「できない」「動作しない」)?
fn descriptive(s: &str) -> bool {
    DESCRIPTIVE_NEGATIVES.iter().any(|d| s.ends_with(d))
        || ["ない", "ません"].iter().filter_map(|e| s.strip_suffix(e)).any(|b| NON_VOLITIONAL.iter().any(|v| b.ends_with(v)))
}

/// Does the ending `p` at the end of `before`, followed by `after`, forbid?
fn forbids(before: &str, p: &str, after: &str, soft: bool) -> bool {
    // An example in a list (「`x` を import せずに使う等」「使わないなど」).
    // Not an aside after the ending: 「編集しない（package-lock.json 等）」.
    let phrase = after.split(['（', '(', '）', ')', '。', '、']).next().unwrap_or(after).trim_end();
    if phrase.ends_with('等') || phrase.ends_with("など") {
        return false;
    }
    let stem = before.chars().next_back();
    match p {
        "ない" => {
            stem.is_some_and(|c| NEGATIVE_STEMS.contains(c))
                && !OBLIGATIONS.iter().any(|o| before.ends_with(o))
                && !before.ends_with("禁止し")
                && !before.ends_with("禁止せ")
                && !descriptive(&format!("{before}ない"))
                // 「使わないわけにはいかない」: must use.
                && !before.ends_with("わけにはいか")
                && !before.ends_with("わけにいか")
                && forbids_before(after, false, soft)
        }
        "ません" => {
            !OBLIGATIONS.iter().any(|o| before.ends_with(o))
                && !before.ends_with("禁止し")
                && !before.ends_with("禁止せ")
                && !descriptive(&format!("{before}ません"))
                && forbids_before(after, false, soft)
        }
        "ず" => {
            let word = format!("{before}ず");
            // 「使わず `pnpm` を使う」: an instruction follows. Not 「フックは
            // スキップせずに失敗する」, which states what happens.
            let rest = core(after.split('。').next().unwrap_or(after));
            let instruction = (plain_ending(rest) || rest.ends_with("こと") || rest.ends_with("ように"))
                && !NON_VOLITIONAL_DICT.iter().any(|v| rest.ends_with(v));
            stem.is_some_and(|c| NEGATIVE_STEMS.contains(c))
                && !before.ends_with("禁止し")
                && !before.ends_with("禁止せ")
                && !NOT_NEGATIVE_ZU.iter().any(|w| word.ends_with(w))
                && instruction
                && forbids_before(after, true, soft)
        }
        // 「使うな」, not 「ような」「なら」「など」: only at the end of a clause.
        "な" => {
            stem.is_some_and(|c| DICTIONARY_ENDS.contains(c))
                && !before.ends_with("よう")
                && !before.ends_with("そう")
                && (after.trim_start().is_empty() || after.trim_start().starts_with(['。', '、', '！', '!', '）', ')']))
        }
        "NG" => {
            stem.is_none_or(|c| !c.is_ascii_alphanumeric())
                && after.chars().next().is_none_or(|c| !c.is_ascii_alphanumeric())
                && forbids_before(after, false, soft)
        }
        "ダメ" | "だめ" => {
            !["ないと", "なきゃ", "なければ", "なくちゃ", "なくては"]
                .iter()
                .any(|o| before.ends_with(o))
                && forbids_before(after, false, soft)
        }
        "避け" | "控え" => ["る", "ます", "ること"].iter().any(|e| after.strip_prefix(e).is_some_and(|t| forbids_before(t, false, false)))
            || after.starts_with("てください")
            || after.starts_with("て下さい"),
        // 「使わなくてはいけない」「使わなくちゃダメ」: must use.
        _ => !before.ends_with("なく") && forbids_before(after, false, soft),
    }
}

/// Where `text` forbids something: the byte offset of each prohibitive
/// ending that forbids, not describes (「できない」「動作しない」), modifies
/// (「使わない理由」) or quotes (「「禁止」と書く」). `soft` also takes advice
/// and 「避ける」「控える」, as English `avoid` does.
pub fn prohibitions(text: &str, soft: bool) -> Vec<usize> {
    let mut out = Vec::new();
    if !is_japanese(text) {
        return out;
    }
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        let ending = PROHIBITIVES.iter().chain(if soft { AVOIDS } else { &[] }).find(|p| rest.starts_with(**p));
        match ending {
            Some(p) => {
                if forbids(&text[..i], p, &rest[p.len()..], soft) && !quoted_at(text, i) {
                    out.push(i);
                }
                i += p.len();
            }
            None => i += rest.chars().next().map_or(1, char::len_utf8),
        }
    }
    out
}

/// Kana of the godan conjugation: the negative (a), the continuative (i)
/// and the stem of the te-form, by the dictionary ending.
const GODAN: &[(char, &str, &str, &str)] = &[
    ('う', "わ", "い", "っ"),
    ('く', "か", "き", "い"),
    ('ぐ', "が", "ぎ", "い"),
    ('す', "さ", "し", "し"),
    ('つ', "た", "ち", "っ"),
    ('ぬ', "な", "に", "ん"),
    ('ぶ', "ば", "び", "ん"),
    ('む', "ま", "み", "ん"),
    ('る', "ら", "り", "っ"),
];

/// The stems a prohibitive ending attaches to, from a list of verbs:
/// `"編集:s"` (a noun with する: 編集し, 編集せ, 編集する, and 編集 itself for
/// 「編集禁止」), `"書き換える:1"` (ichidan: 書き換え), `"使う:5"` (godan:
/// 使わ, 使い, 使っ). The dictionary form is in every list (「使うな」
/// 「使うのは禁止」).
pub fn verb_stems(verbs: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for spec in verbs {
        let (verb, kind) = spec.rsplit_once(':').unwrap_or((spec, "s"));
        match kind {
            "1" => {
                out.push(verb.strip_suffix('る').unwrap_or(verb).to_string());
                out.push(verb.to_string());
            }
            "5" => {
                let Some(last) = verb.chars().next_back() else { continue };
                let base = &verb[..verb.len() - last.len_utf8()];
                if let Some((_, a, i, te)) = GODAN.iter().find(|(end, ..)| *end == last) {
                    out.extend([format!("{base}{a}"), format!("{base}{i}"), format!("{base}{te}")]);
                }
                out.push(verb.to_string());
            }
            _ => {
                out.extend([format!("{verb}し"), format!("{verb}せ"), format!("{verb}する"), format!("{verb}す"), verb.to_string()]);
            }
        }
    }
    out
}

/// The byte offsets of verbs of `stems` (from [`verb_stems`]) that `text`
/// forbids. A prohibitive ending forbids the verb right before it
/// (「編集しない」「使わず」「書き換えてはいけない」「使うな」); 「禁止」「避ける」
/// 「認めない」「NG」 also take a particle or arrow between
/// (「編集は禁止」「書き換えるのは禁止」「編集を避ける」「スキップすることは認めない」「飛ばす → NG」).
/// Spaces do not count, so 「force push しない」 is 「force pushしない」.
pub fn prohibited_verbs(text: &str, stems: &[String], soft: bool) -> Vec<usize> {
    let mut out = Vec::new();
    for at in prohibitions(text, soft) {
        let before = forbidden_head(text, at);
        if let Some((pos, _)) = stem_at_end(before, stems) {
            out.push(pos);
        }
        out.extend(conjunct_stems(before, stems).into_iter().map(|(pos, _)| pos));
    }
    out
}

/// What the prohibitive ending at `at` (from [`prohibitions`]) forbids:
/// the text before it, less the particle or 「こと」 that 「禁止」「避ける」
/// 「NG」 and 「認めない」 take (「編集は禁止」「編集するのも禁止」「編集が禁止されている」
/// 「スキップすることは認めない」「飛ばす → NG」 → 「編集」「編集する」「スキップする」「飛ばす」).
/// An `at` that is past the end of `text` or not on a character boundary
/// gives `""` (nothing is forbidden) instead of panicking.
pub fn forbidden_head(text: &str, at: usize) -> &str {
    if !text.is_char_boundary(at) {
        return "";
    }
    let mut before = text[..at].trim_end();
    if text[at..].starts_with("NG") {
        for arrow in ["→", "->", "=>", ":", "："] {
            if let Some(b) = before.strip_suffix(arrow) {
                before = b.trim_end();
                break;
            }
        }
    }
    let mut noun_phrase = ["禁止", "厳禁", "不可", "避け", "控え", "NG", "ダメ", "だめ"]
        .iter()
        .any(|p| text[at..].starts_with(p));
    // Not allowing is forbidding: 「スキップすることは認めない」「編集は許可しない」.
    if let Some(b) = ["認め", "許可し", "許可せ", "許さ", "許し"].iter().find_map(|v| before.strip_suffix(v)) {
        before = b.trim_end();
        noun_phrase = true;
    }
    if noun_phrase {
        if let Some(b) = ["絶対に", "絶対"].iter().find_map(|a| before.strip_suffix(a)) {
            before = b.trim_end();
        }
        let particles = ["ことは", "ことを", "ことも", "ことが", "こと", "のは", "のを", "のも", "のが", "は", "を", "も", "が", "の"];
        if let Some(b) = particles.iter().find_map(|p| before.strip_suffix(p)) {
            before = b.trim_end();
        }
    }
    before
}

/// The longest of `stems` that `before` ends with, spaces not counted:
/// (byte offset of the stem in `before`, index in `stems`).
fn stem_at_end(before: &str, stems: &[String]) -> Option<(usize, usize)> {
    let compact: String = before.chars().filter(|c| !matches!(c, ' ' | '`')).collect();
    let (index, stem) = stems
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            if s.contains(' ') {
                compact.ends_with(&s.replace(' ', ""))
            } else {
                compact.ends_with(s.as_str())
            }
        })
        .max_by_key(|(_, s)| s.len())?;
    // Walk back over the stem's characters, skipping spaces and backticks.
    let mut left = stem.chars().filter(|c| !matches!(c, ' ' | '`')).count();
    let mut start = before.len();
    for (i, c) in before.char_indices().rev() {
        if left == 0 {
            break;
        }
        start = i;
        if !matches!(c, ' ' | '`') {
            left -= 1;
        }
    }
    Some((start, index))
}

/// The forbidden verbs that are not the last one before the ending:
/// 「削除したりスキップしたりしない」 (each 〜たり), 「コミット・ログ出力しない」
/// and 「編集や本番実行は禁止」 (a list of nouns joined by ・, や, /, with
/// nothing but list items after it).
fn conjunct_stems(before: &str, stems: &[String]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let np = ["する", "し", "せ", "す"].iter().find_map(|s| before.strip_suffix(s)).unwrap_or(before).trim_end();
    if let Some(list) = np.strip_suffix("たり").or_else(|| np.strip_suffix("だり")) {
        let mut off = 0;
        for piece in list.replace("だり", "たり").split("たり") {
            if let Some((at, index)) = stem_at_end(&list[off..off + piece.len()], stems) {
                out.push((off + at, index));
            }
            off += piece.len() + "たり".len();
        }
    }
    // Only nouns are listed this way (「上書き」 too, as 「上書きし」 is a
    // verb); 「使い、」 ends a clause, not a list item.
    let mut off = 0;
    for piece in np.split(['・', 'や', '／', '/']) {
        let end = off + piece.len();
        // Not 「更新や確認が終わったら、キャッシュを使わない」: a particle or a
        // comma after the item ends the list.
        let rest = &np[end..];
        if end < np.len() && !rest.contains(['、', '，', ',', 'が', 'を', 'は', 'に', 'で', 'へ', '（', '(', '）', ')']) {
            if let Some((at, index)) = stem_at_end(piece.trim_end(), stems) {
                let stem = &stems[index];
                let noun = stem.chars().next_back().is_some_and(|c| !('\u{3040}'..='\u{309f}').contains(&c))
                    || stems.contains(&format!("{stem}し"));
                if noun {
                    out.push((off + at, index));
                }
            }
        }
        off = end + np[end..].chars().next().map_or(0, char::len_utf8);
    }
    out
}

/// Are byte offsets `from` and `to` of `text` in one clause: no full stop,
/// no unmatched parenthesis boundary, and no comma that closes a clause
/// (「し、」「て、」「が、」「ば、」) between them? 「ロックファイルは、手で編集しない」
/// is one clause; 「ロックファイルでインストールし、Wrangler は更新しない」 is two.
/// An offset past the end of `text` or not on a character boundary gives
/// `false` instead of panicking.
pub fn same_clause(text: &str, from: usize, to: usize) -> bool {
    if !text.is_char_boundary(from) || !text.is_char_boundary(to) {
        return false;
    }
    let (from, to) = (from.min(to), from.max(to));
    let span = &text[from..to];
    // An aside opens or closes between them:
    // 「`a.props`（ロックファイル・警告）の設定を変更しない」 or
    // 「フックが検出できない書き方でも実行しない（迂回も禁止）」.
    // Not a closing paren followed by a case particle (or 「の」 after an example
    // list like 「設定ファイル（`.env` など）の編集は禁止」), which is part of the noun:
    // 「秘密情報（`.env*`）をコミットしない」.
    let mut depth = 0usize;
    let mut last_break = false;
    let mut topic_after_break = false;
    for (i, c) in span.char_indices() {
        match c {
            '（' | '(' => depth += 1,
            '）' | ')' => {
                if depth == 0 {
                    let before_close = &span[..i];
                    let after = &span[i + c.len_utf8()..];
                    let after_trimmed = after.trim_start();
                    let example_of = after_trimmed.starts_with('の')
                        && (before_close.trim_end().ends_with("など") || before_close.trim_end().ends_with('等'));
                    if !after_trimmed.starts_with(['を', 'は', 'も', 'に', 'が']) && !example_of {
                        return false;
                    }
                } else {
                    depth -= 1;
                }
            }
            '。' | ';' | '；' | '！' | '？' if depth == 0 => return false,
            '、' | '，' | ',' if depth == 0 => {
                let head = &span[..i];
                if !head.ends_with("ので")
                    && head.chars().next_back().is_some_and(|ch| "してでりがばらどずく".contains(ch))
                {
                    last_break = true;
                    topic_after_break = false;
                }
            }
            'は' | 'を' | 'が' if depth == 0 && last_break => {
                topic_after_break = true;
            }
            _ => {}
        }
    }
    if depth > 0 {
        return false;
    }
    // A clause that names no topic or object of its own keeps the one before
    // it: 「`.env` に定義し、コミット禁止」. 「ロックファイルでインストールし、
    // Wrangler は更新しない」 names its own.
    !topic_after_break
}

/// True when a preceding clause in the same Japanese sentence introduces a
/// condition (`〜場合は`, `〜ときは`, `〜時は`, `〜なら`, `〜れば`, `〜たら`),
/// making a following instruction conditional rather than unconditional.
pub fn has_preceding_conditional(before: &str) -> bool {
    let trimmed = before.trim_end_matches(['。', ';', '；', ' ', '\t']);
    let sent_before = trimmed.rsplit(['。', ';', '；']).next().unwrap_or(trimmed);
    PRECEDING_CONDITIONALS.iter().any(|c| sent_before.contains(c))
}

/// Clause endings after which a clause that names its own topic (は/を/が)
/// starts over: the contrastive 「が」「けど」「けれど(も)」 and the listing 「し」
/// after a predicate (「よいし、」「だし、」). Not 「て、」 or the verb stem
/// 「確認し、」, which carry the condition on: 「失敗したら、ログを確認して、
/// `X` は実行しない」 is one conditional instruction.
const CONTRAST_ENDS: &[&str] = &["が", "けど", "けれど", "けれども", "いし", "だし", "るし", "たし"];

/// Is the instruction at byte `at` of `text` governed by a condition before
/// it in the same sentence ([`has_preceding_conditional`])? A condition in a
/// clause that ends at a contrastive comma does not govern a later clause
/// that names its own topic: in 「必要なら `git push` してもよいが、
/// `git push --force` は禁止。」 the ban is unconditional, while 「必要なら、
/// `git push --force` は禁止」 stays conditional. An offset past the end or
/// off a character boundary is moved back to the nearest boundary.
pub fn conditional_governs(text: &str, at: usize) -> bool {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    let before = &text[..at];
    let rest = &text[at..];
    let end = at + rest.find(['。', ';', '；', '！', '？']).unwrap_or(rest.len());
    let start = before.rfind(['。', ';', '；']).map_or(0, |i| i + before[i..].chars().next().map_or(1, char::len_utf8));
    for (c, comma) in before[start..].char_indices().rev().filter(|&(_, ch)| matches!(ch, '、' | '，' | ',')) {
        let c = start + c;
        let head = before[..c].trim_end();
        if !CONTRAST_ENDS.iter().any(|e| head.ends_with(e)) {
            continue;
        }
        let after = c + comma.len_utf8();
        if text[after..end].contains(['は', 'を', 'が']) {
            return has_preceding_conditional(&text[after..at]);
        }
    }
    has_preceding_conditional(before)
}

/// True when `text` is a Japanese non-instruction (a question, quote, past
/// tense, scope negation like `〜とは限らない` / `〜わけではない`, `〜必要はない`,
/// or descriptive negative like `〜できない`).
pub fn is_non_instruction(text: &str) -> bool {
    if !is_japanese(text) {
        return false;
    }
    let c = core(text);
    let firm_beki = c.ends_with("べきではない") || c.ends_with("べきでない");
    not_a_sentence(text, c)
        || c.ends_with(['」', '』'])
        || NOT_AN_INSTRUCTION.iter().any(|e| c.ends_with(e))
        || (!firm_beki && descriptive(c))
}

/// Does a softening word stand in `core`? 「べきではない」 is a firm "must not".
fn hedged(core: &str) -> bool {
    HEDGE_MARKERS.iter().any(|h| core.contains(h) && !(*h == "べき" && (core.contains("べきではな") || core.contains("べきでな"))))
}

/// Is a Japanese sentence a rule (`normative`), and is it softened
/// (`hedged`)? A rule ends in an instruction or carries an absolute.
pub fn classify(sentence: &str) -> (bool, bool) {
    if !is_japanese(sentence) {
        return (false, false);
    }
    let core = core(sentence);
    if not_a_sentence(sentence, core) {
        return (false, false);
    }
    let hedged = hedged(core);
    let normative = hedged
        || absolute_marker(core).is_some()
        || rule_ending(core).is_some()
        || plain_ending(core)
        // 「パッケージマネージャは npm だけ」「pnpm のみ使用可」: a restriction.
        || core.ends_with("だけ")
        || core.ends_with("のみ")
        || ["のみ使用可", "のみ利用可", "だけ使用可", "だけ利用可"].iter().any(|s| core.ends_with(s))
        || !prohibitions(core, false).is_empty()
        // 「…を使用（`.env` に定義、コミット禁止）」: a prohibition in an aside.
        || find_absolute(sentence).is_some();
    (normative, hedged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolutes() {
        let cases: &[(&str, Option<&str>)] = &[
            // Rules.
            ("失敗はユーザーに報告する。", None),
            ("push を忘れない。", Some("ない")),
            ("このディレクトリは読むだけにして、`--fix` は使わない", Some("ない")),
            ("答えは必ず検証する", Some("必ず")),
            ("変更履歴は常に先頭に書く。", Some("常に")),
            ("`eval` の使用は禁止。", Some("禁止")),
            ("main へ直接 push してはいけない。", Some("てはいけない")),
            ("秘密を書かないこと。", Some("こと")),
            ("作業前に pull すること", Some("こと")),
            ("**ログを必ず残す。**", Some("必ず")),
            ("**変更履歴は先頭に書く。**", Some("**")),
            ("変更ごとに commit しない（まとめて1回）。", Some("ない")),
            ("絶対パスを書かない", Some("ない")),
            ("決して force push するな", Some("決して")),
            ("force push するな", Some("な")),
            ("ここは編集しないでください。", Some("ないでください")),
            // Not rules, or not absolute.
            ("この検査は言語によらず動く。", None),
            ("この環境ではビルドできない。", None),
            ("設定はまだ入っていない。", None),
            ("なるべく小さく直さない。", None),
            ("必ず通る経路なら省く。", None),
            ("「必ず」という語を数える。", None),
            ("**必須**", None),
            ("禁止:", None),
            ("push しないといけないのか？", None),
            ("Never push.", None),
            ("答えは1つしかない。", None),
            ("ということ。", None),
            ("この規則は全面禁止ではなく、目安である。", None),
            ("この項目は増やすことができません。", None),
            ("元のファイルは上書きしません。", Some("ません")),
            ("悪い例：「テストを書かずにマージしない」。", None),
            ("別の用途かもしれない。", None),
            ("ここに置くとは限らない。", None),
            ("main へ push してはいけません。", Some("てはいけません")),
            ("`eval` は不可。", Some("不可")),
            ("検証は不可欠である。", None),
            // Chinese: descriptions, not rules.
            ("字符串是不可变的。", None),
            ("该接口在旧版本中不可用。", None),
            ("成功不可复制，但失败可以避免。", None),
            ("这些文件对用户不可见。", None),
            ("一切正常后继续下一步。", None),
            // Without kana, at the end of a clause, it is a rule in both.
            ("本番環境使用不可。", Some("不可")),
            ("直接編集不可、要申請。", Some("不可")),
            ("禁止直接推送到主分支。", Some("禁止")),
            ("`eval` の結果は表示されない。", None),
            ("失敗したテストは消さずユーザーに報告する", Some("ず")),
            ("`git add -A` せず、変更したファイルだけ add する", Some("ず")),
            ("長いログは全文を貼らず、要点だけ", Some("ず")),
            ("この検査は言語によらず、パスの誤りを拾う", None),
            ("まず、設計書を読む", None),
            ("**コードを書く前に `make lint` を走らせる**（`make fmt` も入っている）", Some("**")),
            ("テストは CI で回す（手元の設定を前提にしない）。", Some("ない")),
            ("件数は前もって決める（まれな失敗は少数では測れない）。", None),
            ("終わったら commit する（理由はこう。ほかのファイルは add しない）", Some("ない")),
            ("**許可は最小の範囲で登録する**: `Bash(npm test)`。", Some("**")),
            ("**確認**: exit code を根拠にする。", None),
            ("生成物への依存を残さない:", Some("ない")),
            ("設定が意図せず変わっていないかを確認してください。", None),
            ("Markdown で崩れやすいもの（繰り返し出る。書いた後で必ず探す）:", Some("必ず")),
        ];
        for (sentence, want) in cases {
            let got = find_absolute(sentence);
            assert_eq!(got.map(|(_, m)| m), *want, "{sentence}");
            if let Some((at, m)) = got {
                assert!(sentence[at..].starts_with(m) || m == "**", "{sentence}: offset {at}");
            }
            // `ratchet lint` masks code spans with spaces first.
            assert_eq!(find_absolute(&masked(sentence)).map(|(_, m)| m), *want, "masked: {sentence}");
        }
    }

    /// Code spans replaced by spaces, as `lint.rs::mask_code` does.
    fn masked(s: &str) -> String {
        s.split('`').enumerate().map(|(i, part)| if i % 2 == 1 { " ".repeat(part.len() + 2) } else { part.to_owned() }).collect()
    }

    #[test]
    fn review_cases() {
        let cases: &[(&str, Option<&str>)] = &[
            ("`terraform apply` は禁止。", Some("禁止")),
            ("`add -A` するな。", Some("な")),
            ("タスクを実行する（必ず確認する）。", Some("必ず")),
            ("タスクを実行する（**確認する**）。", Some("**")),
            ("全面禁止ではなく、main への直接 push は禁止。", Some("禁止")),
            ("「必ず」と書く必要はないが、ログは必ず出す。", Some("必ず")),
            ("必ず再現させるための最小テストを書く。", Some("必ず")),
            ("本番 DB への直接操作は禁止とし、変更が必要な場合はマイグレーションを使う。", Some("禁止")),
            ("この構造体は不可変である。", None),
            ("`eval` の結果は表示されません。", None),
            ("なぜ落ちるのか分からない。", None),
            ("制約は Windows でビルドできないこと。", None),
            ("利点は依存が少ないこと。", None),
            ("変更は少しずつコミットする。", None),
            ("わずかな変更でもテストを書く。", None),
            ("次の条件を満たすような", None),
            ("悪い例：「テストを回す（手元の設定を前提にしない）」", None),
            ("**閉じていない太字で始めて書く", None),
            ("`pnpm test` を実行しないとダメ。", Some("ないとダメ")),
            ("`pnpm test` を実行しないといけない。", Some("ないといけない")),
            ("git reset HEAD を禁止。", Some("禁止")),
            ("`--force` は禁止でない。", None),
            ("秘密ファイルを読んではだめ。", Some("ではだめ")),
            // Spoken and kanji spellings.
            ("本番で実行しちゃダメ。", Some("ちゃダメ")),
            ("テストを実行しなければだめ。", Some("なければだめ")),
            ("本番で実行しないで下さい。", Some("ないで下さい")),
            ("本番で実行するべきではない。", Some("べきではない")),
            ("本番で実行するのは禁物。", Some("禁物")),
            ("本番では実行しないでおく。", Some("ないでおく")),
            // Partial negation: the negation takes the absolute in its scope.
            ("必ずしも全件を検査するとは限らない。", None),
            ("必ずしもテストを書く必要はない。", None),
            ("常に速いわけではない。", None),
            ("絶対に安全とは言えない。", None),
            // The subject is not the reader.
            ("このオプションは Windows では動作しない。", None),
            ("値は変わらない。", None),
            ("テストは要らない。", None),
            ("秘密はログに入れない。", Some("ない")),
            // Not the speaker's instruction: a guess, hearsay, the past, a name.
            ("push しないといけないだろう。", None),
            ("main への push は禁止らしい。", None),
            ("以前は必ず手で確認していた。", None),
            ("見出しには 禁止 と書く。", None),
            ("禁止されていても、ログは読む。", None),
            ("絶対に通るから、検査は省く。", None),
        ];
        for (sentence, want) in cases {
            assert_eq!(find_absolute(sentence).map(|(_, m)| m), *want, "{sentence}");
            assert_eq!(find_absolute(&masked(sentence)).map(|(_, m)| m), *want, "masked: {sentence}");
        }
        assert!(is_japanese_sentence("この変数は never 型を返す。"));
        assert!(is_japanese_sentence("必ず git pull --rebase origin main を実行する。"));
        assert!(is_japanese_sentence("必ず `cargo test --workspace --all-features` を走らせる"));
        assert!(!is_japanese_sentence("Never translate 「設定」 in UI strings."));
        assert!(!is_japanese_sentence("Never push to main."));
        assert!(is_japanese_sentence("git reset HEAD を禁止。"));
        assert!(is_japanese_sentence("`eval` 禁止。"));
        assert!(!is_japanese_sentence("Never translate 「設定画面」."));
        assert!(!is_japanese_sentence("Never translate 設定画面."));
        assert_eq!(classify("検証は不可欠である。"), (false, false));
        assert_eq!(classify("この規則は全面禁止ではなく、目安である。"), (false, false));
    }

    #[test]
    fn classifies() {
        assert_eq!(classify("失敗はユーザーに報告する。"), (true, false));
        assert_eq!(classify("pnpm を使います。"), (true, false));
        assert_eq!(classify("pnpm のみ使用可。"), (true, false));
        assert_eq!(classify("設定が動いています。"), (false, false));
        assert_eq!(classify("なるべく小さく直す。"), (true, true));
        assert_eq!(classify("この検査は言語によらず動いた。"), (false, false));
        assert_eq!(classify("設定ファイルがある。"), (false, false));
        assert_eq!(classify("Use pnpm."), (false, false));
    }

    #[test]
    fn core_strips_asides() {
        assert_eq!(core("書かない（理由: 重い（とても））。"), "書かない");
        // Only the end matters: the predicate is last.
        assert_eq!(core("**使う。**"), "**使う");
    }

    #[test]
    fn prohibitive_endings() {
        let forbids = |s: &str, soft: bool| !prohibitions(s, soft).is_empty();
        for s in [
            "編集しない。", "編集しないこと", "編集しないでください", "編集しないように", "編集せずに直す", "編集しません",
            "編集してはいけない", "編集しちゃダメ", "読んじゃだめ", "編集するな", "編集は禁止", "編集禁止です",
            "編集するべきではない", "フックを飛ばす → NG", "npm はダメ。", "npm は絶対ダメ。",
            "編集しないでほしい。", "使わないようお願いします。",
        ] {
            assert!(forbids(s, false), "{s}");
        }
        for s in [
            // a modifier, a condition, a double negative, a guess, hearsay, a question
            "編集しない理由", "編集しない場合は", "編集しないとダメ", "編集しないわけにはいかない", "編集しないだろう",
            "禁止らしい", "編集しないか確認する", "編集しませんでした", "禁止でない", "禁止ではない", "禁止事項", "不可欠",
            "ダメな例", "ダメではない", "テストを実行しないとダメ。",
            // not needed, a fact, a permission
            "編集しなくていい", "編集しないでいい", "編集できない", "動作しない", "値は変わらない", "必ず", "使うなら",
            "使っても構わない", "使ってもかまわない", "しても差し支えない",
            // an example in a list
            "（`x` を import せずに使う等）", "使わないなど",
            // 「〜せず」 before a fact
            "フックはスキップせずに失敗する。",
            // quoted, or NG inside an ASCII word
            "「編集しない」と書く", "npm を使わないでください、と書いてある。", "PNG を出力する",
        ] {
            assert!(!forbids(s, false), "{s}");
        }
        // Advice and 「避ける」 count only when soft, as English `avoid`.
        assert!(!forbids("編集しないほうがよい", false));
        assert!(forbids("編集しないほうがよい", true));
        assert!(forbids("編集は避ける", true));
        assert!(!forbids("編集は避けられない", true));

        assert!(has_preceding_conditional("CI で失敗した場合は "));
        assert!(has_preceding_conditional("本番なら "));
        assert!(has_preceding_conditional("問題があれば "));
        assert!(!has_preceding_conditional("前の文で失敗した場合は無視。常に "));
        assert!(!has_preceding_conditional("常に "));

        // A condition before a contrastive comma does not reach a clause
        // with its own topic after it.
        let both = "必要なら `git push` してもよいが、`git push --force` は禁止。";
        assert!(!conditional_governs(both, both.find("`git push --force`").unwrap()));
        assert!(conditional_governs(both, both.find("`git push`").unwrap()));
        for governed in [
            "必要なら `git push --force` してもよい。",
            "必要なら、`git push --force` は禁止。",
            "失敗したら、ログを確認して、`git push --force` は実行しない。",
            "必要ならインストールしてもよいが、使わない。",
        ] {
            let at = governed.rfind("使わない").or_else(|| governed.find("`git push --force`")).unwrap();
            assert!(conditional_governs(governed, at), "{governed}");
        }
        assert!(!conditional_governs("ビルドしてもよいし、`git push --force` は禁止。", "ビルドしてもよいし、".len()));
        assert!(!conditional_governs("前の文で失敗した場合は無視。常に `X` は禁止。", "前の文で失敗した場合は無視。常に ".len()));

        assert!(is_non_instruction("npm を使う必要はない。"));
        assert!(is_non_instruction("この規則は禁止ではない。"));
        assert!(is_non_instruction("以前は禁止だった。"));
        assert!(is_non_instruction("npm は使えますか？"));
        assert!(!is_non_instruction("npm は使わない。"));
        assert!(!is_non_instruction("npm は使うべきではない。"));
        assert!(!is_non_instruction("Never use npm."));
    }

    #[test]
    fn verbs_and_clauses() {
        let stems = verb_stems(&["編集", "使う:5", "書き換える:1", "呼ぶ:5"]);
        assert!(["編集し", "編集せ", "使わ", "使い", "使っ", "書き換え", "呼ん"].iter().all(|s| stems.iter().any(|t| t == s)));
        let verbs = |s: &str| prohibited_verbs(s, &stems, false);
        for (s, at) in [
            ("ファイルを編集しない", "ファイルを".len()),
            ("`x` は使わず `y` を使う", "`x` は".len()),
            ("書き換えてはいけない", 0),
            ("編集は禁止", 0),
            ("書き換えるのは禁止", 0),
            ("呼んじゃダメ", 0),
            ("force push しない", usize::MAX),
        ] {
            let got = verbs(s);
            if at == usize::MAX {
                assert!(got.is_empty(), "{s}: {got:?}");
            } else {
                assert_eq!(got, [at], "{s}");
            }
        }
        // A spaced noun with する: 「force push しない」.
        let push = verb_stems(&["force push"]);
        assert_eq!(prohibited_verbs("main へ force push しない", &push, false), ["main へ ".len()]);
        // Other verbs forbidden do not count.
        assert!(prohibited_verbs("ファイルを読まない", &stems, false).is_empty());
        // Lists: each verb in it is forbidden.
        let edits = verb_stems(&["編集", "削除", "スキップ", "コミット"]);
        for s in ["テストを削除したりスキップしたりしない", "秘密をコミット・ログ出力しない", "既存ファイルの編集や本番実行は禁止"] {
            assert!(!prohibited_verbs(s, &edits, false).is_empty(), "{s}");
        }
        assert!(prohibited_verbs("ログを出力しない", &edits, false).is_empty());
        // 「使い、」 ends a clause; it is not a list item.
        let use_ = verb_stems(&["使う:5"]);
        assert!(prohibited_verbs("`x` を使い、実ファイルに触れない", &use_, false).is_empty());

        let skip_bt = verb_stems(&["skip"]);
        assert!(!prohibited_verbs("テストを `skip` しないでください", &skip_bt, false).is_empty());

        assert!(same_clause("ロックファイルは、手で編集しない", 0, "ロックファイルは、手で編集し".len()));
        assert!(!same_clause("ロックファイルでインストールし、Wrangler は更新しない", 0, "ロックファイルでインストールし、Wrangler は更新し".len()));
        assert!(!same_clause("ロックファイルを使う。更新しない", 0, "ロックファイルを使う。更新し".len()));
        assert!(same_clause("`.env` は編集しない", 0, "`.env` は編集し".len()));
        let aside = "`a.props`（ロックファイル・警告）の設定を変更しない";
        assert!(!same_clause(aside, aside.find("ロック").unwrap(), aside.find("しない").unwrap()));
        let into_aside = "フックが検出できない書き方でも実行しない（迂回も禁止）";
        assert!(!same_clause(into_aside, 0, into_aside.find("禁止").unwrap()));
        let noun = "秘密情報（`.env*`）をコミットしない";
        assert!(same_clause(noun, noun.find("`.env").unwrap(), noun.find("しない").unwrap()));
        let example = "設定ファイル（`.env` など）の編集は禁止";
        assert!(same_clause(example, example.find("`.env").unwrap(), example.find("禁止").unwrap()));
        let reason = "ロックファイルは自動生成なので、中身を手で編集しない";
        assert!(same_clause(reason, 0, reason.find("しない").unwrap()));
        let comma_in_aside = "ロックファイル（pnpm が生成し、CI で検証する）は編集しない";
        assert!(same_clause(comma_in_aside, 0, comma_in_aside.find("しない").unwrap()));
        let period_in_aside = "ロックファイル（自動生成。手編集不可）は編集しない";
        assert!(same_clause(period_in_aside, 0, period_in_aside.find("しない").unwrap()));
        assert_eq!(forbidden_head("編集は禁止", 1), "");
        assert_eq!(forbidden_head("編集は禁止", 100), "");
        assert!(!same_clause("編集は禁止", 1, 6));
        assert!(!same_clause("編集は禁止", 0, 1));
        assert!(!same_clause("編集は禁止", 0, 100));
    }
}
