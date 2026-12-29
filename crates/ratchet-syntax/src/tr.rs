//! Turkish guidance sentences: which ones state a rule. The verb comes last
//! and its ending carries the instruction: `kullan` (use), `kullanma` (do not
//! use), `kullanılmaz` (is not to be used), `kullanılmalı` (must be used). So
//! what counts is the word a clause ends with, not a word anywhere in it:
//! `kullanmadan` (without using) and `kullanma kılavuzu` (user manual) are no
//! prohibitions.
//!
//! Words are compared without their diacritics and in lower case, because
//! guides are also written on English keyboards (`calistirma`) and in
//! capitals (`KULLANMA`, whose `I` is `ı`).

/// Verbs a guide gives instructions with: (stem, passive stem, is the form in
/// `-ma` a common noun too). `okuma` is "do not read" and "reading"; without
/// other signs such a word is taken for the noun. An empty passive: its
/// negative (`açılmaz`, "does not open") mostly states a fact.
const VERBS: &[(&str, &str, bool)] = &[
    ("kullan", "kullanil", false),
    ("yap", "yapil", false),
    ("et", "edil", false),
    ("calistir", "calistiril", true),
    ("yurut", "yurutul", true),
    ("cagir", "cagril", false),
    ("baslat", "baslatil", true),
    ("durdur", "durdurul", true),
    ("ekle", "eklen", false),
    ("sil", "silin", true),
    ("kaldir", "kaldiril", true),
    ("cikar", "cikaril", true),
    ("degistir", "degistiril", false),
    ("duzenle", "duzenlen", true),
    ("duzelt", "duzeltil", true),
    ("guncelle", "guncellen", true),
    ("yaz", "yazil", false),
    ("oku", "okun", true),
    ("ac", "", false),
    ("kapat", "kapatil", true),
    ("koy", "konul", false),
    ("at", "atil", false),
    ("gonder", "gonderil", true),
    ("al", "alin", false),
    ("ver", "veril", false),
    ("tut", "tutul", false),
    ("birak", "birakil", false),
    ("gec", "gecil", false),
    ("atla", "atlan", false),
    ("atlat", "atlatil", false),
    ("dokun", "dokunul", false),
    ("elle", "ellen", false),
    ("bulas", "", false),
    ("karis", "", false),
    ("kurcala", "kurcalan", false),
    ("unut", "unutul", false),
    ("olustur", "olusturul", true),
    ("uret", "uretil", true),
    ("uydur", "uydurul", false),
    ("varsay", "varsayil", false),
    ("goster", "gosteril", true),
    ("gizle", "gizlen", true),
    ("tasi", "tasin", true),
    ("kopyala", "kopyalan", true),
    ("yukle", "", true),
    ("kur", "kurul", true),
    ("indir", "indiril", true),
    ("uygula", "", true),
    ("dogrula", "dogrulan", true),
    ("incele", "incelen", true),
    ("ara", "", true),
    ("sor", "sorul", false),
    ("iste", "istenil", false),
    ("bekle", "beklenil", true),
    ("bak", "bakil", false),
    ("de", "", false),
    ("soyle", "soylen", false),
    ("sun", "sunul", false),
    ("oner", "", false),
    ("belirt", "belirtil", false),
    ("tanimla", "tanimlan", true),
    ("adlandir", "adlandiril", true),
    ("birlestir", "birlestiril", true),
    ("paylas", "paylasil", false),
    ("sakla", "saklan", true),
    ("kaydet", "kaydedil", false),
    ("logla", "loglan", true),
    ("pushla", "pushlan", false),
    ("commitle", "commitlen", false),
    ("mergele", "mergelen", false),
    ("yayinla", "yayinlan", true),
    ("cevir", "cevril", true),
    ("ayir", "ayril", true),
    ("boz", "", false),
    ("gevset", "gevsetil", true),
    ("gom", "gomul", true),
    ("tekrarla", "tekrarlan", true),
    ("guven", "guvenil", false),
    ("ilerle", "", true),
    ("kisalt", "kisaltil", true),
    ("say", "", false),
    ("ol", "", false),
];

/// Verbs whose negative says what a part of the project, or an agent, is not
/// to do: `testler sabit port kullanmaz`, `servisler birbirine erişmez`. Of
/// others it says how something behaves: `çalışmaz`, `gelmez`, `bulunmaz`.
const KEPT_FROM: &[&str] =
    &["kullan", "eris", "yaz", "yap", "cagir", "dokun", "degistir", "duzenle", "sil", "at", "calistir", "kopyala"];

/// `girmez` is one of them after these: `anahtarlar repoya girmez`.
const KEPT_OUT_OF: &[&str] = &["repoya", "depoya", "gite", "commite", "koda", "loga", "loglara"];

/// Passive stems whose `-amaz` is "cannot" and not "must not": `okunamaz` is
/// unreadable.
const CANNOT: &[&str] = &["okun", "dogrulan", "durdurul", "indiril", "kurul", "uretil", "gosteril", "tasin"];

/// Adverbs that make an instruction absolute (never, always, by all means).
/// `zaman` counts after `her` (always) and `hiçbir` (never).
const ADVERBS: &[(&str, &str)] = &[
    ("asla", "asla"),
    ("sakin", "sak\u{131}n"),
    ("katiyen", "katiyen"),
    ("kesinlikle", "kesinlikle"),
    ("mutlaka", "mutlaka"),
    ("daima", "daima"),
    ("muhakkak", "muhakkak"),
    ("hicbir", "hi\u{e7}bir zaman"),
    ("her", "her zaman"),
];

/// Adverbs after which any word in `-ma` is a prohibition, whatever its verb.
const NEVER: &[&str] = &["asla", "sakin", "katiyen", "kesinlikle", "hicbir"];

/// Negative endings that only a verb has: `-mayın`, `-mamalı`, `-masın`.
const NEGATIVE_ENDINGS: &[&str] = &[
    "mayin", "meyin", "mayiniz", "meyiniz", "mamali", "memeli", "mamalidir", "memelidir", "mamalisin", "memelisin",
    "mamalisiniz", "memelisiniz", "mamaliyiz", "memeliyiz", "masin", "mesin", "masinlar", "mesinler", "mayacaksin",
    "meyeceksin", "mayacaksiniz", "meyeceksiniz", "mayalim", "meyelim",
];

/// "Must": `-malı` and its persons.
const MUST_ENDINGS: &[&str] = &[
    "mali", "meli", "malidir", "melidir", "malisin", "melisin", "malisiniz", "melisiniz", "maliyiz", "meliyiz", "malilar",
    "meliler",
];

/// Nouns and adjectives that end like `-malı`.
const NOT_MUST: &[&str] = &[
    "temeli", "temelidir", "emeli", "normali", "ihmali", "hamali", "minimali", "maksimali", "optimali", "formali", "ekstremali",
    "temeliyiz", "animeli", "yemeli",
];

/// Words that say something is required, as the last word of a clause.
const REQUIRED: &[&str] = &[
    "gerekir", "gerekiyor", "gerekmektedir", "gerekli", "gereklidir", "lazim", "sart", "sarttir", "zorunlu", "zorunludur",
    "zorunda", "zorundadir", "zorundasin", "zorundasiniz", "zorundayiz", "mecburi", "mecburidir",
];

/// Those of [`REQUIRED`], and `yasak`, that also label a field or a table
/// cell: `ad: zorunlu`, `| Yasak |`.
const LABELS: &[&str] = &["gerekli", "zorunlu", "sart", "mecburi", "yasak"];

/// Words that soften a rule: "if possible", "preferably", "usually".
const HEDGES: &[&str] = &[
    "mumkunse", "tercihen", "genellikle", "genelde", "onerilir", "onerilmez", "tavsiye", "olabildigince", "oldugunca",
    "oldukca", "gerekmedikce", "ideal", "tercih",
];

/// Words no English sentence has, in the spelling without diacritics.
const TURKISH_WORDS: &[&str] = &[
    "asla", "sakin", "hicbir", "kesinlikle", "mutlaka", "daima", "zaman", "ve", "veya", "bir", "bu", "icin", "gibi",
    "yalnizca", "sadece", "yasak", "yasaktir", "zorunlu", "zorunludur", "gerekir", "gerekiyor", "lazim", "degil", "yok",
    "olarak", "olan", "sonra", "yerine", "dogrudan", "herhangi", "butun", "ancak", "cunku", "eger", "ise", "lutfen",
    "mumkunse", "kullan", "kullanin", "calistir", "calistirin", "tum",
];

/// Words that show a sentence to be English.
const ENGLISH_WORDS: &[&str] = &[
    "the", "a", "is", "are", "be", "of", "to", "in", "and", "or", "not", "never", "always", "must", "do", "don't", "with", "for",
    "use", "if", "when", "it", "this", "that", "should", "from", "by", "as",
];

/// A word or a code span of a sentence.
struct Token<'a> {
    at: usize,
    end: usize,
    /// The word in lower case and without diacritics; of a code span the
    /// case ending after it (`` `npm`'i ``: `i`).
    word: String,
    /// The content of a code span.
    code: Option<&'a str>,
    /// How many parentheses it stands in.
    depth: usize,
    quoted: bool,
}

/// What follows a word.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    /// Another word: the sentence goes on.
    Word,
    /// The end of the sentence; true with a full stop or exclamation mark.
    End(bool),
    /// A mark that closes a clause.
    Mark(char),
}

/// What the last word of a clause says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Says {
    /// `kullanma`, `kullanmayın`, `kullanılmaz`, `yasak`
    Forbids(&'static str),
    /// `kullanılmalı`, `zorunlu`, `gerekir`
    Requires(&'static str),
    /// `kullan`, `kullanın`
    Instructs,
    /// `kullanılır`: how it is done here.
    Describes,
}

/// `c` in lower case and without its diacritic; `None` for a combining mark.
fn fold(c: char) -> Option<char> {
    Some(match c {
        '\u{300}'..='\u{36f}' => return None,
        'ç' | 'Ç' => 'c',
        'ğ' | 'Ğ' => 'g',
        'ı' | 'I' | 'İ' | 'î' | 'Î' => 'i',
        'ö' | 'Ö' => 'o',
        'ş' | 'Ş' => 's',
        'ü' | 'Ü' | 'û' | 'Û' => 'u',
        'â' | 'Â' => 'a',
        '\u{2019}' => '\'',
        c if c.is_ascii() => c.to_ascii_lowercase(),
        c => c.to_lowercase().next().unwrap_or(c),
    })
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '\u{300}'..='\u{36f}')
}

fn tokens(text: &str) -> Vec<Token<'_>> {
    let mut out: Vec<Token> = Vec::new();
    let mut at = 0;
    let mut depth = 0usize;
    let mut quoted = false;
    while let Some(c) = text[at..].chars().next() {
        let rest = &text[at + c.len_utf8()..];
        if c == '`' {
            if let Some(len) = rest.find('`') {
                let end = at + 1 + len + 1;
                out.push(Token { at, end, word: String::new(), code: Some(&rest[..len]), depth, quoted });
                at = end;
                // The case ending of the code: `` `npm`'i ``.
                let after = &text[at..];
                if let Some(ending) = after.strip_prefix(['\'', '\u{2019}']) {
                    let len = ending.find(|c| !is_word_char(c)).unwrap_or(ending.len());
                    if let Some(last) = out.last_mut().filter(|_| len > 0) {
                        last.word = ending[..len].chars().filter_map(fold).collect();
                        at += after.len() - ending.len() + len;
                        last.end = at;
                    }
                }
                continue;
            }
        } else if is_word_char(c) {
            let mut end = at;
            let mut chars = text[at..].char_indices().peekable();
            while let Some((i, c)) = chars.next() {
                let joins = matches!(c, '\'' | '\u{2019}' | '-' | '_' | '/' | '.')
                    && chars.peek().is_some_and(|(_, next)| is_word_char(*next));
                if !is_word_char(c) && !joins {
                    break;
                }
                end = at + i + c.len_utf8();
            }
            let raw = &text[at..end];
            // `commit'leme`: the apostrophe after a foreign word is no part of it.
            let word = raw.chars().filter_map(fold).filter(|c| *c != '\'').collect();
            out.push(Token { at, end, word, code: None, depth, quoted });
            at = end;
            continue;
        }
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '"' => quoted = !quoted,
            '\u{201c}' | '«' => quoted = true,
            '\u{201d}' | '»' => quoted = false,
            _ => {}
        }
        at += c.len_utf8();
    }
    out
}

/// The part of a word that is inflected: `yazma/çalıştırma` ends in
/// `çalıştırma`.
fn inflected(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

fn next(text: &str, end: usize) -> Next {
    let rest = text[end..].trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '*' | '_'));
    match rest.chars().next() {
        None => Next::End(false),
        Some('.' | '!' | '\u{2026}') => Next::End(true),
        Some('-') if rest[1..].starts_with(' ') => Next::Mark('-'),
        Some(c @ (',' | ';' | ':' | '(' | ')' | '\u{2014}' | '\u{2013}' | '\u{2192}' | '|' | '?')) => Next::Mark(c),
        Some(']') if !rest[1..].starts_with('(') => Next::Mark(']'),
        // A symbol after a rule: `yasak ❌`.
        Some(c) if !c.is_alphanumeric() && !c.is_ascii() && !matches!(c, '\u{201d}' | '\u{2019}' | '»') => Next::Mark(c),
        Some(_) => Next::Word,
    }
}

fn verb(stem: &str) -> Option<&'static (&'static str, &'static str, bool)> {
    VERBS.iter().find(|(active, ..)| *active == stem)
}

fn passive(stem: &str) -> bool {
    !stem.is_empty() && VERBS.iter().any(|(_, passive, _)| *passive == stem)
}

/// The stem of `word` in one of `endings`; the stem has a vowel, so `mayın`
/// (a mine) is no ending.
fn stem_of<'a>(word: &'a str, endings: &[&str]) -> Option<&'a str> {
    endings.iter().filter_map(|e| word.strip_suffix(e)).find(|stem| stem.len() >= 2 && stem.contains(['a', 'e', 'i', 'o', 'u']))
}

/// `kullanılmaz`, `kullanılamaz`: is not to be used.
fn is_not_done(word: &str) -> bool {
    ["maz", "mez"].iter().filter_map(|e| word.strip_suffix(e)).any(|stem| {
        passive(stem) || stem.strip_suffix(['a', 'e']).is_some_and(|stem| passive(stem) && !CANNOT.contains(&stem))
    })
}

/// `kullanmaz`, `kullanamaz` of a verb in [`KEPT_FROM`].
fn is_kept_from(word: &str) -> bool {
    ["maz", "mez", "mazlar", "mezler"]
        .iter()
        .filter_map(|e| word.strip_suffix(e))
        .any(|stem| KEPT_FROM.contains(&stem) || stem.strip_suffix(['a', 'e']).is_some_and(|stem| KEPT_FROM.contains(&stem)))
}

/// `kullan`, `kullanın`, `kullanınız`, `kullanalım`.
fn is_imperative(word: &str) -> bool {
    if verb(word).is_some() {
        return true;
    }
    ["in", "un", "yin", "yun", "iniz", "unuz", "yiniz", "yunuz", "alim", "elim", "yalim", "yelim"].iter().any(|e| {
        word.strip_suffix(e).is_some_and(|stem| {
            let vowel = stem.ends_with(['a', 'e', 'i', 'o', 'u']);
            // `et`, `git`: the t of the stem softens (`edin`).
            (vowel == e.starts_with('y')) && (verb(stem).is_some() || stem == "ed" || stem == "kayded")
        })
    })
}

/// Is `word` a form only a Turkish verb has?
fn is_verb_form(word: &str) -> bool {
    let word = inflected(word);
    stem_of(word, NEGATIVE_ENDINGS).is_some()
        || (stem_of(word, MUST_ENDINGS).is_some() && !NOT_MUST.contains(&word) && word.len() >= 6)
        || (word.len() >= 5 && ["ma", "me"].iter().filter_map(|e| word.strip_suffix(e)).any(|s| verb(s).is_some()))
        || is_not_done(word)
        || is_kept_from(word)
}

/// What of `text` outside code speaks for Turkish and against it: Turkish
/// words, a letter only Turkish has, English words.
fn evidence(text: &str) -> (usize, bool, usize) {
    let (mut turkish, mut letters, mut english) = (0usize, false, 0usize);
    for prose in text.split('`').step_by(2) {
        for word in prose.split(|c: char| !is_word_char(c) && !matches!(c, '\'' | '\u{2019}')).filter(|w| !w.is_empty()) {
            if ENGLISH_WORDS.iter().any(|w| w.eq_ignore_ascii_case(word)) {
                english += 1;
                continue;
            }
            letters |= word.contains(['ğ', 'Ğ', 'ı', 'İ', 'ş', 'Ş']);
            if word.len() < 2 || word.len() > 40 {
                continue;
            }
            let folded: String = word.chars().filter_map(fold).filter(|c| *c != '\'').collect();
            let known = TURKISH_WORDS.contains(&folded.as_str()) || (folded != "ideal" && HEDGES.contains(&folded.as_str()));
            turkish += usize::from(known || is_verb_form(&folded));
        }
    }
    (turkish, letters, english)
}

/// A longer "sentence" is data on one line, not prose.
const MAX_SENTENCE: usize = 8 << 10;

/// Is `text` Turkish prose? English terms in it do not count against it
/// (`commit mesajına imza ekleme`), English function words do.
pub fn is_turkish(text: &str) -> bool {
    if text.len() > MAX_SENTENCE {
        return false;
    }
    let (turkish, letters, english) = evidence(text);
    if turkish == 0 {
        return letters && english == 0;
    }
    turkish + usize::from(letters) > english
}

/// May a sentence of `text` be Turkish? For a line of several sentences,
/// where [`is_turkish`] asks about one.
pub fn may_be_turkish(text: &str) -> bool {
    let (turkish, letters, _) = evidence(text);
    turkish > 0 || letters
}

/// The adverb that starts at token `i`.
fn adverb(tokens: &[Token], i: usize) -> Option<&'static str> {
    let (word, name) = ADVERBS.iter().find(|(w, _)| tokens[i].word == *w && tokens[i].code.is_none())?;
    let followed = |w: &str| tokens.get(i + 1).is_some_and(|t| t.word == w);
    let last = if matches!(*word, "her" | "hicbir") {
        if !followed("zaman") {
            // `hiçbir koşulda`, `hiçbir şekilde`: under no circumstances.
            let never = *word == "hicbir" && ["kosulda", "sekilde", "durumda"].iter().any(|w| followed(w));
            return never.then_some("hi\u{e7}bir");
        }
        i + 1
    } else {
        i
    };
    // `her zaman çalışan testler`: tests that always work.
    let participle = tokens.get(last + 1).is_some_and(|t| {
        t.code.is_none()
            && t.word.len() >= 5
            && ["yan", "yen", "san", "sen", "ran", "ren", "lan", "len", "nan", "nen"].iter().any(|e| t.word.ends_with(e))
            && verb(&t.word).is_none()
    });
    (!participle).then_some(*name)
}

/// The first token of the clause of token `i`: after the last word that ends
/// a clause of its own.
fn clause_start(text: &str, tokens: &[Token], i: usize) -> usize {
    (0..i)
        .rev()
        .find(|&k| tokens[k].depth == tokens[i].depth && matches!(next(text, tokens[k].end), Next::End(_) | Next::Mark(';' | ':' | ',')))
        .map_or(0, |k| k + 1)
}

/// Is the word in `-ma` at token `i` the prohibition and not the noun?
/// `Dosya silme` is "deleting files" as a title and "do not delete files" as
/// a rule; what stands around it decides, and in doubt it is the noun.
fn forbids_as_verb(text: &str, tokens: &[Token], i: usize, noun_too: bool) -> bool {
    let start = clause_start(text, tokens, i);
    let clause = &tokens[start..i];
    if (0..i).any(|k| adverb(tokens, k).is_some_and(|_| NEVER.contains(&tokens[k].word.as_str()))) {
        return true;
    }
    let Some(previous) = i.checked_sub(1).map(|p| &tokens[p]) else { return false };
    // `aynı düzeltme` (the same fix), `okuma ve yazma` (reading and writing).
    if ["ayni", "bu", "ilk", "son", "her"].contains(&previous.word.as_str()) {
        return false;
    }
    let is_noun = |t: &Token| t.code.is_none() && t.word.len() >= 4 && (t.word.ends_with("ma") || t.word.ends_with("me"));
    if ["ve", "veya", "ile"].contains(&previous.word.as_str()) && i >= 2 && is_noun(&tokens[i - 2]) {
        // `Dosyayı silme veya değiştirme.` is a sentence, `Kod okuma ve yazma` a title.
        return next(text, tokens[i].end) == Next::End(true);
    }
    let object = clause.iter().any(|t| t.code.is_some());
    let words = i - (0..i).rev().find(|&k| matches!(next(text, tokens[k].end), Next::End(_))).map_or(0, |k| k + 1) + 1;
    match next(text, tokens[i].end) {
        Next::End(true) | Next::Mark(';') => words >= 2,
        Next::Mark(':') => !noun_too && words >= 3,
        Next::Mark(',') => {
            // `silme, taşıma ve kopyalama işlemleri` lists nouns.
            let listed = tokens[i + 1..].iter().take(4).any(is_noun);
            // `dosyayı silme, taşı`: an instruction follows.
            let instructs = || {
                let end = (i + 1..tokens.len()).find(|&k| next(text, tokens[k].end) != Next::Word);
                end.is_some_and(|k| k > i + 1 && is_imperative(&tokens[k].word))
            };
            !listed && (object || (!noun_too && words >= 2) || (words >= 2 && instructs()))
        }
        Next::Word => false,
        _ => object || (!noun_too && (words >= 3 || matches!(tokens[i].word.as_str(), "kullanma" | "yapma" | "dokunma" | "unutma"))),
    }
}

/// What the word at token `i` says, when a clause ends with it.
fn says(text: &str, tokens: &[Token], i: usize) -> Option<Says> {
    let token = &tokens[i];
    let after = next(text, token.end);
    if token.code.is_some() || token.quoted || matches!(after, Next::Word | Next::Mark('?')) {
        return None;
    }
    let word = inflected(&token.word);
    if LABELS.contains(&word) {
        // A label or a field's property, not a sentence: `Yasak:`,
        // `ad: zorunlu`, `(zorunlu)`.
        let before = text[..token.at].trim_end_matches([' ', '*', '_']);
        let named = (0..i).any(|k| adverb(tokens, k).is_none() && tokens[k].word != "zaman" && tokens[k].depth == token.depth);
        let labelled = before.ends_with([':', '|', '[', ',', '=']) || (before.ends_with('(') && word != "yasak");
        if !named || labelled {
            return None;
        }
    }
    if matches!(word, "yasak" | "yasaktir") {
        return Some(Says::Forbids("yasak"));
    }
    // `kullanmak yok`
    if word == "yok" && i > 0 && ["mak", "mek"].iter().any(|e| tokens[i - 1].word.ends_with(e)) {
        return Some(Says::Forbids("yok"));
    }
    if REQUIRED.contains(&word) && i > 0 {
        return Some(Says::Requires("zorunlu"));
    }
    if stem_of(word, NEGATIVE_ENDINGS).is_some() {
        return Some(Says::Forbids("-ma"));
    }
    if word.len() >= 5 && !NOT_MUST.contains(&word) && stem_of(word, MUST_ENDINGS).is_some() {
        return Some(Says::Requires("-mal\u{131}"));
    }
    let kept_out = word == "girmez" && i > 0 && KEPT_OUT_OF.contains(&tokens[i - 1].word.as_str());
    if is_not_done(word) || (i > 0 && is_kept_from(word)) || kept_out {
        // Not `artık kullanılmaz` (no longer used), nor a reason (`çünkü`).
        let fact = tokens[..i].iter().any(|t| matches!(t.word.as_str(), "artik" | "cunku"));
        return (!fact).then_some(Says::Forbids("-maz"));
    }
    for ending in ["ma", "me"] {
        let Some(stem) = word.strip_suffix(ending) else { continue };
        let known = verb(stem);
        let never = (0..i).any(|k| NEVER.contains(&tokens[k].word.as_str()) && adverb(tokens, k).is_some());
        if known.is_none() && !(never && word.len() >= 5 && after != Next::Mark(',')) {
            continue;
        }
        if forbids_as_verb(text, tokens, i, known.is_none_or(|(.., noun)| *noun)) {
            return Some(Says::Forbids("-ma"));
        }
        return None;
    }
    // `kaçının`, `kaçınılmalı` are read above and here: avoid.
    if i > 0 && (is_imperative(word) || matches!(word, "kacin" | "kacinin" | "kacininiz")) {
        return Some(Says::Instructs);
    }
    if ["ir", "ur"].iter().filter_map(|e| word.strip_suffix(e)).any(passive) {
        return Some(Says::Describes);
    }
    None
}

/// Is it a question, or a sentence whose last word takes the rule back:
/// `yasak değil`, `zorunlu mu`?
fn is_question(text: &str) -> bool {
    text.trim_end().trim_end_matches(['*', '_', '"', ')']).ends_with('?')
}

fn is_hedged(tokens: &[Token]) -> bool {
    tokens.iter().enumerate().any(|(i, t)| {
        t.code.is_none()
            && (HEDGES.contains(&t.word.as_str())
                // `kullanmamaya çalış`: try not to use.
                || (t.word.starts_with("calis")
                    && matches!(t.word.as_str(), "calis" | "calisin")
                    && i > 0
                    && (tokens[i - 1].word.ends_with("maya") || tokens[i - 1].word.ends_with("meye"))))
    })
}

/// Hedged, with no `asla` that would make a part of it absolute after all:
/// `Kısa fonksiyon tercih et, asla global kullanma.`
fn is_soft(tokens: &[Token]) -> bool {
    is_hedged(tokens) && !(0..tokens.len()).any(|k| NEVER.contains(&tokens[k].word.as_str()) && adverb(tokens, k).is_some())
}

fn find_in(text: &str, asides: usize) -> Option<(usize, &'static str)> {
    let tokens = tokens(text);
    if is_question(text) || is_soft(&tokens) {
        return None;
    }
    let mut from = 0;
    for i in 0..tokens.len() {
        if tokens[i].depth > 0 {
            continue;
        }
        let Some(says) = says(text, &tokens, i) else { continue };
        let absolute = (from..i)
            .filter(|&k| tokens[k].depth == 0 && !tokens[k].quoted)
            .find_map(|k| adverb(&tokens, k).map(|name| (tokens[k].at, name)));
        match (says, absolute) {
            (Says::Forbids(_) | Says::Requires(_) | Says::Instructs, Some(found)) => return Some(found),
            (Says::Forbids(name) | Says::Requires(name), None) => return Some((tokens[i].at, name)),
            _ => {}
        }
        from = i + 1;
    }
    if asides == 0 {
        return None;
    }
    // A rule in an aside: `pnpm kullan (npm yasak)`.
    let mut depth = 0usize;
    let mut start = 0;
    let mut in_code = false;
    for (at, c) in text.char_indices() {
        match c {
            '`' => in_code = !in_code,
            '(' if !in_code => {
                if depth == 0 {
                    start = at + 1;
                }
                depth += 1;
            }
            ')' if !in_code && depth > 0 => {
                depth -= 1;
                let quoted = tokens.iter().any(|t| t.at >= start && t.at < at && t.quoted);
                if depth == 0 && !quoted {
                    if let Some((found, name)) = find_in(&text[start..at], asides - 1) {
                        return Some((start + found, name));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// The first word of `sentence` that makes it an absolute Turkish rule:
/// `(byte offset, marker)`. The adverb if there is one (`asla`), else the
/// word that carries the ending. `sentence` has its code spans masked.
pub fn find_absolute(sentence: &str) -> Option<(usize, &'static str)> {
    if is_turkish(sentence) { find_in(sentence, 2) } else { None }
}

/// Is `sentence` a rule, and is it a softened one?
pub fn classify(sentence: &str) -> (bool, bool) {
    if !is_turkish(sentence) || is_question(sentence) {
        return (false, false);
    }
    let tokens = tokens(sentence);
    let rule = (0..tokens.len()).any(|i| says(sentence, &tokens, i).is_some());
    let hedged = is_hedged(&tokens);
    (rule || hedged, hedged)
}

/// A prohibition of quoted commands: `` `npm` veya `yarn` çalıştırma ``.
#[derive(Debug, PartialEq, Eq)]
pub struct CommandBan {
    /// `run`, `use` or `call`.
    pub verb: &'static str,
    pub commands: Vec<String>,
    /// Where the first command starts and the prohibition ends.
    pub start: usize,
    pub end: usize,
    /// The sentence limits the ban (`CI'da`, `testler geçmeden`, `hariç`): a
    /// rule would block the command where the sentence allows it.
    pub sometimes: bool,
    /// What to run instead: `` yerine `pnpm` kullan ``.
    pub instead: Option<String>,
}

/// Words before a quoted command that do not limit the ban on it.
const NO_LIMIT: &[&str] = &[
    "asla", "sakin", "katiyen", "kesinlikle", "hicbir", "zaman", "kosulda", "sekilde", "durumda", "lutfen", "bu", "projede",
    "repoda", "depoda", "kendin", "kendi", "basina", "elle", "manuel", "dogrudan", "komut", "komutu",
];

/// Words that ask for a person's consent: blocking the command until then is
/// what such a sentence wants.
const CONSENT: &[&str] = &[
    "onay", "onayi", "onayim", "izin", "izni", "iznim", "onaysiz", "izinsiz", "sormadan", "onaylamadan", "onaylamadikca",
    "sormadikca", "istemedikce", "istemeden", "soylemedikce",
];

/// Words that only go with those of [`CONSENT`].
const WITH_CONSENT: &[&str] =
    &["kullanici", "kullanicinin", "kullanicidan", "kullaniciya", "bana", "benden", "ben", "acik", "acikca", "almadan", "olmadan"];

/// Words after a ban that limit it.
const LIMITS: &[&str] = &[
    "haric", "disinda", "istisna", "istisnasi", "ancak", "ama", "fakat", "kadar", "once", "sirasinda", "gerekirse", "gerekmedikce",
    "olmadikca", "mumkunse", "sadece", "yalnizca", "yalniz", "tek", "zorunluysa", "gerekiyorsa",
];

/// Words between a command and the verb: `` `rm` komutunu çalıştırma ``.
const BETWEEN: &[&str] = &[
    "komutunu", "komutu", "komutlarini", "komutlari", "islemini", "islemi", "islemlerini", "islemleri",
    "asla", "sakin", "kesinlikle", "katiyen", "hicbir", "zaman", "dogrudan",
];

/// The same before `yasak`: `` `rm` kullanımı yasak ``.
const BEFORE_BANNED: &[&str] = &[
    "kullanimi", "kullanmak", "kullanilmasi", "calistirmak", "calistirilmasi", "calistirma", "kullanma", "yapmak", "yapilmasi",
];

/// The case endings of a command that is the object of its verb.
const OBJECT_ENDINGS: &[&str] = &["", "i", "u", "yi", "yu"];

/// The verb of a ban in the terms of the English template.
fn command_verb(word: &str) -> Option<&'static str> {
    let word = inflected(word);
    let starts = |stems: &[&str]| stems.iter().any(|s| word.starts_with(s));
    if starts(&["kullan", "yasak"]) {
        Some("use")
    } else if starts(&["cagir", "cagril"]) {
        Some("call")
    } else if starts(&["calistir", "yurut", "baslat", "yapma", "yapilma", "atma", "atilma"]) {
        Some("run")
    } else {
        None
    }
}

/// Is token `i` part of a condition of consent (`bana sormadan`, `kullanıcı
/// onayı almadan`)? `bana` and `almadan` alone are not.
fn asks_consent(tokens: &[Token], i: usize) -> bool {
    let part = |t: &&Token| t.code.is_none() && (CONSENT.contains(&t.word.as_str()) || WITH_CONSENT.contains(&t.word.as_str()));
    let consent = |t: &Token| CONSENT.contains(&t.word.as_str());
    part(&&tokens[i]) && (tokens[i..].iter().take_while(part).any(consent) || tokens[..i].iter().rev().take_while(part).any(consent))
}

/// The prohibitions of quoted commands in `sentence`. The command must be the
/// object of the verb: `` `pnpm test` çalıştırmadan commit atma `` forbids the
/// commit, `` `pnpm test` çalıştırmayı unutma `` nothing.
pub fn command_bans(sentence: &str) -> Vec<CommandBan> {
    let mut out: Vec<CommandBan> = Vec::new();
    if !sentence.contains('`') || !is_turkish(sentence) || is_question(sentence) {
        return out;
    }
    let tokens = tokens(sentence);
    if is_soft(&tokens) {
        return out;
    }
    let mut i = 0;
    while i < tokens.len() {
        let first = i;
        i += 1;
        if tokens[first].code.is_none() || tokens[first].quoted {
            continue;
        }
        // The commands listed: `` `a`, `b` veya `c` ``, `` `a` / `b` ``.
        let mut last = first;
        while OBJECT_ENDINGS.contains(&tokens[last].word.as_str()) {
            let mut k = last + 1;
            let gap_ok = |from: usize, to: usize| sentence[from..to].chars().all(|c| matches!(c, ' ' | ',' | '/' | '*' | '_' | '|' | '+'));
            let mut from = tokens[last].end;
            while tokens.get(k).is_some_and(|t| ["ve", "veya", "ya", "da", "ne", "de"].contains(&t.word.as_str()) && t.code.is_none())
                && gap_ok(from, tokens[k].at)
            {
                from = tokens[k].end;
                k += 1;
            }
            if tokens.get(k).is_some_and(|t| t.code.is_some() && gap_ok(from, t.at)) {
                last = k;
            } else {
                break;
            }
        }
        i = last + 1;
        if tokens[first..=last].iter().any(|t| t.code.is_some() && !OBJECT_ENDINGS.contains(&t.word.as_str())) {
            continue;
        }
        let mut at = last + 1;
        let mut noun = false;
        while let Some(t) = tokens.get(at).filter(|t| t.code.is_none()) {
            let to_banned = BEFORE_BANNED.contains(&t.word.as_str()) && next(sentence, t.end) == Next::Word;
            if !(BETWEEN.contains(&t.word.as_str()) || to_banned || asks_consent(&tokens, at)) {
                break;
            }
            noun |= to_banned;
            at += 1;
        }
        // Only words and spaces may stand between them.
        let Some(token) = tokens.get(at).filter(|t| t.depth == tokens[first].depth) else { continue };
        if sentence[tokens[last].end..token.at].contains([',', ';', ':', '(', ')', '.', '\u{2014}', '\u{2192}', '|']) {
            continue;
        }
        let Some(verb) = command_verb(&token.word).filter(|_| !noun || token.word.starts_with("yasak")) else { continue };
        // `` `deploy.sh` `git push` yapmaz `` says what a script does.
        if is_kept_from(inflected(&token.word)) || !matches!(says(sentence, &tokens, at), Some(Says::Forbids(_))) {
            continue;
        }

        // What limits the ban, from the start of its clause.
        let clause = (0..first)
            .rev()
            .find(|&k| {
                let label = next(sentence, tokens[k].end) == Next::Mark(':') && k < 3 && !tokens[k].word.ends_with("da") && !tokens[k].word.ends_with("de");
                // `Commit'le ama `git push` yapma`: the ban is a clause of its own.
                let but = matches!(tokens[k].word.as_str(), "ama" | "fakat");
                label || but || (says(sentence, &tokens, k).is_some() && next(sentence, tokens[k].end) != Next::Mark('('))
            })
            .map_or(0, |k| k + 1);
        let before = &tokens[clause..first];
        let consent = before.iter().any(|t| CONSENT.contains(&t.word.as_str()));
        let limited = before.iter().any(|t| {
            let w = t.word.as_str();
            !(NO_LIMIT.contains(&w) || CONSENT.contains(&w) || (consent && WITH_CONSENT.contains(&w)))
        });
        let limited_after = (at + 1..tokens.len()).any(|k| {
            // `` yalnızca `pnpm` kullan `` names the alternative.
            LIMITS.contains(&tokens[k].word.as_str()) && tokens.get(k + 1).is_none_or(|t| t.code.is_none())
        });
        let commands: Vec<String> = tokens[first..=last].iter().filter_map(|t| t.code).map(|c| c.trim().to_owned()).collect();
        let instead = (at + 1..tokens.len().saturating_sub(1))
            .find(|&k| {
                tokens[k].code.is_some()
                    && OBJECT_ENDINGS.contains(&tokens[k].word.as_str())
                    && ["kullan", "kullanin", "kullanilir", "kullanilmali", "calistir", "calistirin"].contains(&tokens[k + 1].word.as_str())
            })
            .and_then(|k| tokens[k].code)
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty() && !commands.contains(c));
        out.push(CommandBan { verb, commands, start: tokens[first].at, end: token.end, sometimes: limited || limited_after, instead });
        i = at + 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language() {
        for s in [
            "`npm` kullanma.", "Asla force push yapma.", "Commit mesajina imza ekleme.", "TESTLER GEÇMELİ.", "Çıktıyı göster.",
            "Bu değişken never tipini döndürür.", "Testleri çalıştır.", "npm kullanma",
        ] {
            assert!(is_turkish(s), "{s}");
        }
        for s in [
            "Never use npm.", "Always ask Işıl Yağcı.", "Use the schema theme.", "Run the tests in Türkiye.", "Do not call İlker.",
            "Name the app theme.", "Führe die Tests aus.", "必ずテストする。", "",
            "The Turkish word kullanma is not to be translated.",
        ] {
            assert!(!is_turkish(s), "{s}");
        }
    }

    #[test]
    fn absolutes() {
        // Where the marker stands: the text from it on.
        for (s, from) in [
            // the imperative and its persons
            ("npm kullanma.", "kullanma."),
            ("- npm kullanma", "kullanma"),
            ("Commit mesajına imza eklemeyin.", "eklemeyin."),
            ("Bu dosyaya dokunmayınız.", "dokunmayınız."),
            ("Üretilen dosyaları elle düzenleme.", "düzenleme."),
            ("Testleri atlama, hatayı düzelt.", "atlama, hatayı düzelt."),
            ("Belirsizlikte tahmin etme: kullanıcıya sor.", "etme: kullanıcıya sor."),
            // the passive, the usual form of a written rule
            ("`main` dalına doğrudan push yapılmaz.", "yapılmaz."),
            ("MSVC kullanılmaz; Clang kullanılır.", "kullanılmaz; Clang kullanılır."),
            ("Bu kütüphane ticari projede kullanılamaz.", "kullanılamaz."),
            // the active, of what a part of the project keeps from doing
            ("Testler sabit port kullanmaz.", "kullanmaz."),
            ("Servisler birbirinin veritabanına erişmez.", "erişmez."),
            ("Controller, Repository'yi doğrudan çağıramaz.", "çağıramaz."),
            ("`.env` ve anahtarlar repoya girmez.", "girmez."),
            // must and must not
            ("Commit'ten önce testler çalıştırılmalı.", "çalıştırılmalı."),
            ("Şifreler loglanmamalıdır.", "loglanmamalıdır."),
            ("Tip ipuçları zorunlu (Python).", "zorunlu (Python)."),
            ("Her değişiklik için test yazmak zorundasın.", "zorundasın."),
            ("PR açmadan önce lint çalıştırmak gerekir.", "gerekir."),
            // forbidden
            ("Inline style kullanmak yasaktır.", "yasaktır."),
            ("Hardcoded UI string **yasak**.", "yasak**."),
            ("Test silmek yok.", "yok."),
            // the adverb is the marker
            ("**ASLA `          ` çalıştırma.**", "ASLA `          ` çalıştırma.**"),
            ("Her zaman pnpm kullan.", "Her zaman pnpm kullan."),
            ("Ham SQL'i asla string ile birleştirme", "asla string ile birleştirme"),
            ("Hiçbir koşulda testleri devre dışı bırakma.", "Hiçbir koşulda testleri devre dışı bırakma."),
            ("Sırları sakın repoya koyma!", "sakın repoya koyma!"),
            // an ending on a verb that is not in the list, after an adverb
            ("Kullanıcı girdisini asla sansürleme.", "asla sansürleme."),
            // without diacritics and in capitals
            ("Uretilen dosyalari degistirme.", "degistirme."),
            ("TESTLERİ ATLAMA!", "ATLAMA!"),
            // in an aside
            ("pnpm kullan (npm yasak).", "yasak)."),
            // a condition first: the instruction still holds
            ("Emin değilsen dosyayı silme.", "silme."),
            ("Git push işlemini bana sormadan yapma.", "yapma."),
            ("Testleri yapmadan git push işlemi yapma.", "yapma."),
            ("Testler bozulduysa sakın elleme, kod tabanına bulaşma ve issue aç.", "sakın elleme, kod tabanına bulaşma ve issue aç."),
            ("Kod tabanına bulaşma.", "bulaşma."),
            ("Bu dosyayı elleme.", "elleme."),
            ("Eski kaydı silme, arşive taşı.", "silme, arşive taşı."),
            ("`.env` dosyasını commit'leme.", "commit'leme."),
            ("Kısa fonksiyon tercih et - asla nesneyi mutate etme", "asla nesneyi mutate etme"),
        ] {
            assert_eq!(find_absolute(s).map(|(at, _)| &s[at..]), Some(from), "{s}");
        }
    }

    #[test]
    fn not_absolutes() {
        for s in [
            // the noun in -ma
            "Dosya silme", "Kod okuma ve yazma", "Test çalıştırma adımları aşağıda.", "Kullanma kılavuzunu oku.",
            "Veri silme, taşıma ve kopyalama işlemleri için plan yap.", "Aynı düzeltme, aynı istek", "**Dosya düzenleme:** önce oku",
            "Derleme ve çalıştırma",
            // without doing, the reason for not doing
            "Testleri çalıştırmadan önce derle.", "Bu yöntemi kullanmama nedenimiz hız.",
            // facts
            "Bu komut Windows'ta çalışmaz.", "Bildirim web'e gelmez.", "Bu alan yanıtta bulunmaz.", "Bozuk dosya okunamaz.",
            "Yedek al, çünkü betik dosyayı silmez.", "Fonksiyon her zaman null döndürür.", "Bu alan artık kullanılmaz.",
            "Her zaman çalışan testleri listele.", "Dosya bulunamazsa hata verir.", "Projenin temeli budur.",
            // not required, not forbidden
            "Test yazmak zorunlu değil.", "Bu dosyayı düzenlemek yasak değil.", "Onay gerekmez.", "Test yazmaya gerek yok.",
            // labels
            "Yasak:", "**Zorunlu**", "`name` (zorunlu): kullanıcı adı", "- ad: zorunlu", "Kesinlikle yasak:",
            // a question, a quotation, a link
            "npm kullanmak yasak mı?", "Kullanıcı \"testleri atlama\" yazdı.", "[Testleri atlama](#testler)",
            // softened
            "Mümkünse npm kullanma.", "Gerekmedikçe tüm dosyayı yeniden yazma.",
            "Cuma günü akşama doğru çok gerekmedikçe canlıya alma.", "Yeni bağımlılık eklememeye çalış.", "Kısa fonksiyonlar tercih edilmeli.",
            // plain instructions are no absolutes, as in English
            "Testleri çalıştır.", "Commit mesajları İngilizce yazılır.", "Projede docker kullan.",
            "Projeyi 5173 portunda ayağa kaldır (çalıştır yani).",
            // English
            "Never use npm.",
        ] {
            assert_eq!(find_absolute(s), None, "{s}");
        }
    }

    #[test]
    fn classified() {
        for s in ["Testleri çalıştır.", "pnpm kullanın.", "Commit mesajları İngilizce yazılır.", "npm kullanma.", "Global state'ten kaçının."] {
            assert_eq!(classify(s), (true, false), "{s}");
        }
        for s in ["Mümkünse pnpm kullan.", "Genellikle küçük PR aç.", "Kısa fonksiyonlar tercih et.", "Yeni bağımlılık eklememeye çalış."] {
            assert_eq!(classify(s), (true, true), "{s}");
        }
        for s in ["Proje React ile yazıldı.", "npm yasak mı?", "Dosya silme", "Use pnpm.", "Bu komut Windows'ta çalışmaz."] {
            assert_eq!(classify(s), (false, false), "{s}");
        }
    }

    #[test]
    fn bans() {
        let ban = |s: &str| -> Vec<(String, &'static str, bool, Option<String>)> {
            command_bans(s).into_iter().map(|b| (b.commands.join(" | "), b.verb, b.sometimes, b.instead)).collect()
        };
        let one = |c: &str, verb, sometimes| vec![(c.to_owned(), verb, sometimes, None)];
        for (s, want) in [
            ("`git reset --hard` kullanma.", one("git reset --hard", "use", false)),
            ("**ASLA `git push` çalıştırma.**", one("git push", "run", false)),
            ("`git add -A` / `git add .` yasak.", one("git add -A | git add .", "use", false)),
            ("ASLA `git commit` veya `git push` çalıştırma.", one("git commit | git push", "run", false)),
            ("`rm -rf` komutunu kesinlikle çalıştırmayın.", one("rm -rf", "run", false)),
            ("`sudo`'yu kullanma.", one("sudo", "use", false)),
            ("`git stash` kullanılamaz.", one("git stash", "use", false)),
            ("`terraform apply` çalıştırılmaz.", one("terraform apply", "run", false)),
            ("`docker system prune` kullanımı yasaktır.", one("docker system prune", "use", false)),
            ("Bu projede `git push --force` yapma!", one("git push --force", "run", false)),
            ("Commit'le ama `git push` yapma.", one("git push", "run", false)),
            ("Kullanıcı istemedikçe `git push` yapma.", one("git push", "run", false)),
            ("`git push` işlemini bana sormadan yapma.", one("git push", "run", false)),
            ("`terraform apply` komutunu onay almadan çalıştırma.", one("terraform apply", "run", false)),
            ("Testleri yapmadan `git push` işlemi yapma.", one("git push", "run", true)),
            ("Onay almadan `terraform apply` çalıştırma.", one("terraform apply", "run", false)),
            // the ban does not hold everywhere
            ("CI'da `git push` çalıştırma.", one("git push", "run", true)),
            ("Testler geçmeden `git push` yapma.", one("git push", "run", true)),
            ("`git push` çalıştırma (hotfix hariç).", one("git push", "run", true)),
            ("`git stash` kullanma, sadece acil durumda.", one("git stash", "use", true)),
        ] {
            assert_eq!(ban(s), want, "{s}");
        }
        assert_eq!(
            ban("`npm install` çalıştırma, yerine `pnpm install` kullan."),
            [("npm install".to_owned(), "run", false, Some("pnpm install".to_owned()))]
        );
        assert_eq!(ban("`git gc` çalıştırma; `git prune` kullanma.").len(), 2);
        for s in [
            "`pnpm test` çalıştırmadan commit atma.", "`pnpm test` çalıştırmayı unutma.", "`pnpm test` çalıştır.",
            "`git push` yapmadan önce sor.", "`git push` için bana sormadan commit atma.", "`sudo` ile çalıştırma.", "`git stash` kullanmama nedeni budur.", "`git gc` yasak değil.",
            "`git gc` yasak mı?", "`deploy.sh` `git push` yapmaz.", "Mümkünse `git stash` kullanma.", "`dist/`'e dosya yazma.", "`git gc` artık kullanılmaz.",
            "Kullanıcı \"`git push` yapma\" dedi.", "Never run `git push`.", "` ",
        ] {
            assert_eq!(ban(s), [], "{s}");
        }
    }
}
