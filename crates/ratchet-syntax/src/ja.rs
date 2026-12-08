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
    "てはダメ", "ちゃダメ", "じゃだめ", "じゃダメ", "なければだめ", "なければダメ", "ないで下さい", "禁物", "べきではない",
    "べきでない",
];

/// 「不可」 inside a longer word: 不可欠 (essential), 不可能 (impossible).
const NOT_FUKA: &[char] = &['欠', '能', '逆', '避', '視', '解', '思', '変', '分', '抗', '侵'];

/// Words that soften a rule: "if possible", "preferably", "as a rule".
pub const HEDGE_MARKERS: &[&str] = &[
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
    "できない", "出来ない", "いない", "しかない", "ではない", "じゃない", "がない", "もない", "はない", "しれない", "限らない",
    "にならない", "切れない", "きれない", "かねない", "得ない", "されない", "られない", "わからない", "分からない", "できません",
    "出来ません", "ありません", "いません", "されません", "られません", "しれません", "限りません", "わかりません", "分かりません",
];

/// Verbs whose subject is not the reader: 「値は変わらない」「Windows では
/// 動作しない」 state a fact. A prohibition needs a verb the reader does on
/// purpose. Stems before 「ない」 (and 「ません」 for the する verbs).
const NON_VOLITIONAL: &[&str] = &[
    "要ら", "いら", "変わら", "残ら", "動か", "通ら", "起き", "効か", "足り", "壊れ", "消え", "落ち", "止まら", "終わら",
    "間に合わ", "動作し", "存在し", "一致し", "発生し", "成功し", "失敗し", "変化し", "対応し", "該当し", "依存し", "影響し",
    "機能し", "反応し", "完了し",
];

/// Endings that put the whole sentence out of the reader's hands: a
/// negation over its scope (「必ずしも〜とは限らない」「常に〜わけではない」),
/// a guess, hearsay, or the past (「以前は必ず確認していた」).
const NOT_AN_INSTRUCTION: &[&str] = &[
    "わけではない", "わけじゃない", "わけではありません", "とは限らない", "とは限りません", "とは言えない", "とはいえない",
    "とは言えません", "必要はない", "必要はありません", "必要ない", "だろう", "でしょう", "らしい", "ようだ", "そうだ", "た",
    "だった", "でした",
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
    text.chars().any(is_japanese_char)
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
    let descriptive = |s: &str| {
        DESCRIPTIVE_NEGATIVES.iter().any(|d| s.ends_with(d))
            || NON_VOLITIONAL.iter().any(|v| s.ends_with(&format!("{v}ない")) || s.ends_with(&format!("{v}ません")))
    };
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
        return !["あります", "います", "できます", "なります", "されます", "られます"].iter().any(|d| core.ends_with(d));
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

/// The first absolute marker of `core` that is the skill's own word: not
/// negated (「禁止ではなく」), not part of a longer word (「不可欠」), not
/// quoted, not inside a condition clause. Every occurrence is tried.
fn absolute_marker(core: &str) -> Option<(usize, &'static str)> {
    let own = |at: usize, marker: &str| {
        let after = &core[at + marker.len()..];
        let negated = after.starts_with("ではな")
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


/// Does a softening word stand in `core`? 「べきではない」 is a firm "must not".
fn hedged(core: &str) -> bool {
    HEDGE_MARKERS.iter().any(|h| core.contains(h) && !(*h == "べき" && (core.contains("べきではな") || core.contains("べきでな"))))
}

/// True when `text` contains a Japanese softening/hedge marker (such as
/// 「なるべく」「推奨」「ほうがよい」), excluding firm prohibitions like
/// 「べきではない」.
pub fn is_hedged(text: &str) -> bool {
    hedged(text)
}

/// Multi-character non-instruction, scope-negation, ability, and epistemic
/// markers that disqualify a Japanese sentence from proposing a strict rule.
const DISQUALIFIER_MARKERS: &[&str] = &[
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

/// Conditional clause markers preceding an instruction in the same sentence
/// (`〜場合は`, `〜ときは`, `〜時は`, `〜なら`, `〜れば`, `〜たら`).
const PRECEDING_CONDITIONALS: &[&str] = &[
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

/// True when a Japanese sentence is hedged, descriptive, a question, quoted,
/// past-tense, or negated in scope (e.g. `〜とは限らない`, `〜わけではない`,
/// `〜禁止ではない`, `〜する必要はない`, `〜できない`, `なるべく`, `推奨`).
pub fn is_disqualified(text: &str) -> bool {
    if !is_japanese(text) {
        return false;
    }
    let trimmed = text.trim().trim_end_matches([' ', '\t', '。', '．', '.', '！', '!', '*', '_']);
    if trimmed.ends_with(['？', '?', 'か', '」', '』'])
        || trimmed.ends_with("だった")
        || trimmed.ends_with("でした")
    {
        return true;
    }
    if classify(text).1 || is_hedged(text) {
        return true;
    }
    DISQUALIFIER_MARKERS.iter().any(|d| text.contains(d))
}

/// True when what immediately follows a Japanese negation/prohibition predicate
/// closes a prohibition (`〜しないこと`, `〜しないでください`, `〜しないように`)
/// rather than a noun modifier (`使わない理由`), condition (`使わない場合`),
/// double negative (`使わないとダメ`), modal (`使わないだろう`), or `不可欠`.
pub fn prohibits_following(rest: &str, zu: bool) -> bool {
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

/// True when `rest` (immediately following a positive Japanese instruction
/// predicate) closes an instruction rather than a condition (`場合`, `とき`,
/// `なら`) or hedge.
pub fn positive_follows_ok(rest: &str) -> bool {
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
/// and [`prohibits_following`] accepts what follows the match.
pub fn clause_prohibits(after_target: &str, pred_re: &regex::Regex) -> bool {
    let clause = after_target.split(['。', ';', '；']).next().unwrap_or(after_target);
    pred_re.find_iter(clause).any(|m| {
        let between = &clause[..m.start()];
        if ["場合", "とき", "時は", "なら"].iter().any(|c| between.contains(c)) {
            return false;
        }
        prohibits_following(&clause[m.end()..], m.as_str().ends_with('ず'))
    })
}

/// True when a preceding clause in the same Japanese sentence introduces a
/// condition (`〜場合は`, `〜ときは`, `〜時は`, `〜なら`, `〜れば`, `〜たら`),
/// making a following instruction conditional rather than unconditional.
pub fn has_preceding_conditional(before: &str) -> bool {
    let sent_before = before.rsplit(['。', ';', '；']).next().unwrap_or(before);
    PRECEDING_CONDITIONALS.iter().any(|c| sent_before.contains(c))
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
        || plain_ending(core);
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
    fn shared_catalogue_helpers() {
        assert!(is_hedged("なるべく pnpm を使う"));
        assert!(is_hedged("pnpm の使用を推奨"));
        assert!(!is_hedged("npm は使うべきではない。"));

        assert!(is_disqualified("npm はなるべく使わない。"));
        assert!(is_disqualified("npm を使う必要はない。"));
        assert!(is_disqualified("この規則は禁止ではない。"));
        assert!(is_disqualified("以前は禁止だった。"));
        assert!(is_disqualified("npm は使えますか？"));
        assert!(!is_disqualified("npm は使わない。"));
        assert!(!is_disqualified("npm は使うべきではない。"));
        assert!(!is_disqualified("Never use npm."));

        assert!(has_preceding_conditional("CI で失敗した場合は "));
        assert!(has_preceding_conditional("本番なら "));
        assert!(has_preceding_conditional("問題があれば "));
        assert!(!has_preceding_conditional("前の文で失敗した場合は無視。常に "));
        assert!(!has_preceding_conditional("常に "));

        assert!(prohibits_following("。", false));
        assert!(prohibits_following("でください。", false));
        assert!(prohibits_following("こと。", false));
        assert!(!prohibits_following("ではない。", false));
        assert!(!prohibits_following("とは限らない。", false));
        assert!(prohibits_following(" pnpm を使う", true));
        assert!(!prohibits_following("とも動く", true));

        assert!(positive_follows_ok("。"));
        assert!(positive_follows_ok("こと。"));
        assert!(!positive_follows_ok("ことができる。"));
        assert!(positive_follows_ok("ようにする。"));

        let re = regex::Regex::new("使わない|禁止").unwrap();
        assert!(clause_prohibits(" は使わない。", &re));
        assert!(!clause_prohibits(" を使う場合は禁止。", &re));
        assert!(!clause_prohibits(" は禁止ではない。", &re));
    }
}
