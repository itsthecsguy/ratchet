//! The regex of an action rule (`match.pattern`, `match.content_pattern`).
//!
//! One place compiles it, for `ratchet lint` and for the hook alike, so a
//! pattern is usable in both or in neither.
//!
//! A pattern has two builds, each made on first use:
//!
//! - the **ASCII build**, for text that is all ASCII: `\w`, `\d`, `\s`,
//!   `\b` and case folding cover ASCII only. On ASCII text that is every
//!   character they could match, so the answer is the one the Unicode build
//!   gives; the program is a small fraction of the size (`\w{24}` is a few
//!   kilobytes, not a megabyte) and compiles several times faster.
//! - the **Unicode build**, for any other text.
//!
//! A pattern is usable when either build fits `SIZE_LIMIT`. When only one
//! does, it answers for all text: the ASCII build reads other text as bytes,
//! where a class such as `\w` matches no character outside ASCII.
//!
//! With a word boundary in it, the Unicode build reads text outside ASCII
//! with an engine that needs hundreds of instructions per byte. In a long
//! text it therefore starts where the first match can be at the earliest,
//! which a third build, without the boundaries, finds quickly. That build is
//! made only when it is small for the text, so that it cannot cost more than
//! it saves.

use std::ops::Range;
use std::sync::OnceLock;

use regex::bytes::{Regex as AsciiRegex, RegexBuilder as AsciiBuilder};
use regex::{Regex, RegexBuilder};

/// Compiled size cap of one build, in bytes.
pub const SIZE_LIMIT: usize = 1 << 20;

/// Whether the ASCII build may stand in for the Unicode one on ASCII text.
/// Not for a pattern that names characters outside ASCII, by writing one or
/// by an escape (`\u{17F}`, `\x{212A}`, `\p{..}`): under `(?i)` such a
/// character can fold to an ASCII letter, which only the Unicode build knows.
/// Any `\x`, `\u` or `\p` rules the pattern out; that costs a plain `\x41`
/// the faster build and nothing else.
fn ascii_eligible(pattern: &str) -> bool {
    pattern.is_ascii()
        && !pattern
            .as_bytes()
            .windows(2)
            .any(|w| w[0] == b'\\' && matches!(w[1], b'x' | b'u' | b'U' | b'p' | b'P'))
}

/// Text of this many bytes is worth the third build.
const LONG_TEXT: usize = if cfg!(test) { 8 } else { 4096 };

/// `pattern` with nothing in place of each word boundary (`\b`, `\B`, `\<`,
/// `\>`, `\b{start}` and its kind); `None` when there is none. A boundary
/// takes no text, so the result matches at least where `pattern` matches.
/// A `\b` is an error inside a class, so what stands there is not touched.
pub(crate) fn without_boundaries(pattern: &str) -> Option<String> {
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    let mut found = false;
    while let Some((before, escape)) = rest.split_once('\\') {
        out.push_str(before);
        let c = escape.chars().next()?;
        rest = &escape[c.len_utf8()..];
        if matches!(c, 'b' | 'B' | '<' | '>') {
            found = true;
            out.push_str("(?:)");
            if c == 'b' {
                let names = ["{start}", "{end}", "{start-half}", "{end-half}"];
                rest = names.iter().find_map(|name| rest.strip_prefix(name)).unwrap_or(rest);
            }
        } else {
            out.push('\\');
            out.push(c);
        }
    }
    out.push_str(rest);
    found.then_some(out)
}

fn ascii_build(pattern: &str) -> Option<AsciiRegex> {
    if !ascii_eligible(pattern) {
        return None;
    }
    AsciiBuilder::new(pattern).unicode(false).size_limit(SIZE_LIMIT).build().ok()
}

fn unicode_build(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern).size_limit(SIZE_LIMIT).build()
}

/// `pattern` without its boundaries, for a text of `len` bytes. The time a
/// build takes follows its size, and the time the slow engine takes follows
/// the text: with this limit the build is the cheaper of the two.
fn wider_build(pattern: &str, len: usize) -> Option<Regex> {
    RegexBuilder::new(&without_boundaries(pattern)?).size_limit(SIZE_LIMIT.min(2 * len)).build().ok()
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Why `pattern` cannot be used by a rule, in one line; `None` when it can.
pub fn problem(pattern: &str) -> Option<String> {
    if ascii_build(pattern).is_some() {
        return None;
    }
    match unicode_build(pattern) {
        Ok(_) => None,
        Err(regex::Error::Syntax(s)) => Some(one_line(s.lines().last().unwrap_or("syntax error"))),
        Err(regex::Error::CompiledTooBig(_)) => Some(format!(
            "the compiled pattern is larger than {} KiB, the most a hook loads; use a smaller repetition or an explicit class such as `[A-Za-z0-9_]` in place of `\\w`",
            SIZE_LIMIT / 1024
        )),
        Err(other) => Some(one_line(&other.to_string())),
    }
}

/// True when a rule can use `pattern`.
pub fn usable(pattern: &str) -> bool {
    ascii_build(pattern).is_some() || unicode_build(pattern).is_ok()
}

/// The builds of one pattern, each compiled when first needed. The pattern
/// text is passed to every call: the owner of the cells already holds it.
#[derive(Debug, Default)]
pub struct Pattern {
    ascii: OnceLock<Option<AsciiRegex>>,
    unicode: OnceLock<Option<Regex>>,
    /// The Unicode build of `without_boundaries`; `None` when the pattern has
    /// no boundary, or when the build is too large for the first long text.
    wider: OnceLock<Option<Regex>>,
}

/// The build that answers for one text.
enum Build<'a> {
    Ascii(&'a AsciiRegex),
    Unicode(&'a Regex),
}

impl Pattern {
    pub const fn new() -> Self {
        Pattern { ascii: OnceLock::new(), unicode: OnceLock::new(), wider: OnceLock::new() }
    }

    /// True once a build has been asked for (the compile is deferred until a
    /// text gets as far as the regex).
    pub fn compiled(&self) -> bool {
        self.ascii.get().is_some() || self.unicode.get().is_some()
    }

    fn ascii(&self, raw: &str) -> Option<&AsciiRegex> {
        self.ascii.get_or_init(|| ascii_build(raw)).as_ref()
    }

    fn unicode(&self, raw: &str) -> Option<&Regex> {
        self.unicode.get_or_init(|| unicode_build(raw).ok()).as_ref()
    }

    /// The build for `text`, or `None` when the pattern is not usable.
    fn build(&self, raw: &str, text: &str) -> Option<Build<'_>> {
        if text.is_ascii() {
            self.ascii(raw).map(Build::Ascii).or_else(|| self.unicode(raw).map(Build::Unicode))
        } else {
            self.unicode(raw).map(Build::Unicode).or_else(|| self.ascii(raw).map(Build::Ascii))
        }
    }

    /// A place at `from` or later that no match in `text` starts before;
    /// `None` when there is no match. Each match of `raw` is one of the wider
    /// build too, so none starts before the first match of that one.
    fn earliest(&self, raw: &str, text: &str, from: usize) -> Option<usize> {
        if text.len() - from < LONG_TEXT || text.is_ascii() {
            return Some(from);
        }
        match self.wider.get_or_init(|| wider_build(raw, text.len())) {
            Some(wider) => wider.find_at(text, from).map(|m| m.start()),
            None => Some(from),
        }
    }

    /// True when the pattern `raw` matches somewhere in `text`. A pattern
    /// that is not usable matches nothing.
    pub fn is_match(&self, raw: &str, text: &str) -> bool {
        match self.build(raw, text) {
            Some(Build::Ascii(re)) => re.is_match(text.as_bytes()),
            Some(Build::Unicode(re)) => self.earliest(raw, text, 0).is_some_and(|from| re.is_match_at(text, from)),
            None => false,
        }
    }

    /// The first match of `raw` in `text` that starts at byte `from` or later.
    pub fn find_at(&self, raw: &str, text: &str, from: usize) -> Option<Range<usize>> {
        if from > text.len() {
            return None;
        }
        match self.build(raw, text)? {
            Build::Ascii(re) => re.find_at(text.as_bytes(), from).map(|m| m.range()),
            Build::Unicode(re) => {
                // `find_at` panics inside a character; the callers pass the
                // end of an argument, which is a boundary.
                if !text.is_char_boundary(from) {
                    return None;
                }
                re.find_at(text, self.earliest(raw, text, from)?).map(|m| m.range())
            }
        }
    }

    /// The first match of `raw` in `text`.
    pub fn find(&self, raw: &str, text: &str) -> Option<Range<usize>> {
        self.find_at(raw, text, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Text made of ASCII only, in the shapes a command or a file takes.
    const ASCII_TEXTS: &[&str] = &[
        "",
        "a",
        "npm install --save-dev left-pad",
        "curl -H 'Authorization: Bearer sk-abcdefghijklmnopqrstuvwx' https://api.example.com/v1",
        "git commit -m \"fix: K s S k\"",
        "SK-ABCDEFGHIJKLMNOPQRSTUVWX",
        "rm -rf /\tnode_modules\r\n  dist\x0b\x0c",
        "line one\nline two\n\nconsole.log(1)\n",
        "password = hunter2 # TODO\n",
        "a_b-c.d 0123456789 ~!@#$%^&*()[]{}<>?/\\|`'\";:,",
        "eval $(echo aGVsbG8= | base64 -d)",
        "x\0y\x7f",
    ];

    const PATTERNS: &[&str] = &[
        r"sk-\w{24}",
        r"\bnpm\b",
        r"(?i)bearer\s+[a-z0-9_-]+",
        r"(?i)k",
        r"(?i)[^k]s",
        r"\d+",
        r"\D\d\D",
        r"\W",
        r"\S+\s\S+",
        r"\B-\B",
        r".",
        r"(?s).",
        r"(?m)^line \w+$",
        r"(?m)^$",
        r"[^a-z]",
        r"[[:alpha:]]+[[:^alpha:]]",
        r"[\w&&[^_]]+",
        r"a.c|d.f|_.-",
        r"^$",
        r"(?x) n p m \s i",
        r"\s*$",
        r"(?i)TODO|fixme",
        r"(?-u:\w)+",
        r"(?u:\w)+",
        r"\x41",
        r"console\.log\(",
        r"-{1,2}[a-z-]+",
        r"(?:rm|del)\s+-[a-z]*r[a-z]*f",
    ];

    #[test]
    fn the_ascii_build_answers_as_the_unicode_build_on_ascii_text() {
        let mut ascii_builds = 0;
        for raw in PATTERNS {
            let unicode = unicode_build(raw).ok();
            let Some(ascii) = ascii_build(raw) else { continue };
            ascii_builds += 1;
            let Some(unicode) = unicode else { continue };
            for text in ASCII_TEXTS {
                assert!(text.is_ascii());
                let mut from = 0;
                loop {
                    let a = ascii.find_at(text.as_bytes(), from).map(|m| m.range());
                    let u = unicode.find_at(text, from).map(|m| m.range());
                    assert_eq!(a, u, "pattern {raw:?} on {text:?} from {from}");
                    match a {
                        Some(range) if range.end < text.len() => from = range.end.max(from + 1),
                        _ => break,
                    }
                }
            }
        }
        assert!(ascii_builds >= PATTERNS.len() - 2, "{ascii_builds} of {} patterns have an ASCII build", PATTERNS.len());
    }

    #[test]
    fn a_pattern_naming_a_character_outside_ascii_has_no_ascii_build() {
        for raw in [r"(?i)\u{17F}", r"(?i)\x{212A}", "(?i)\u{17f}", r"\p{L}", r"\x41", "é+"] {
            assert!(ascii_build(raw).is_none(), "{raw:?}");
        }
        // So case folding to an ASCII letter still happens on ASCII text.
        assert!(Pattern::new().is_match(r"(?i)\u{17F}ecret", "Secret"));
        assert!(Pattern::new().is_match("(?i)\u{212a}ey", "key"));
    }

    #[test]
    fn text_outside_ascii_is_read_by_the_unicode_build() {
        assert!(Pattern::new().is_match(r"caf\w\b", "open café"));
        let p = Pattern::new();
        assert_eq!(p.find(r"\w+", "é ab"), Some(0..2));
        assert_eq!(p.find_at(r"\w+", "é ab", 2), Some(3..5));
        // Inside a character: no match, and no panic.
        assert_eq!(p.find_at(r"\w+", "é ab", 1), None);
        assert_eq!(p.find_at(r"\w+", "é ab", 9), None);
        // The same cells answer ASCII text with the other build.
        assert_eq!(p.find(r"\w+", "- ab"), Some(2..4));
        assert!(Pattern::new().is_match(r"(?i)straSSe", "STRASSE Ä"));
    }

    /// The long way and the short way to a match in text outside ASCII say
    /// the same, for patterns and texts put together at random.
    #[test]
    fn the_wider_build_changes_no_answer() {
        const PARTS: &[&str] = &[
            r"\b", r"\b", r"\b", r"\B", r"\<", r"\>", r"\b{start}", r"\b{end}", r"\b{start-half}", r"\b{end-half}", r"(?-u:\b)", r"\b{2}",
            r"(?:\b|-)", r"(?:\Bas)?", r"(?:\bas ?)+", "as", "any", "k", "é", "日", " ", "_", r"\w", r"\W", r"\w+", r"\s*", r"\S*?", ".", r"\\",
            r"\\b", r"[^a\\b]", "^", "$", "(?m)^", "(?m)$", r"\n", "(?i)", "(?s).", "|", r"[a-z]{2,3}", "(?x) # \\b (\n",
        ];
        const PIECES: &[&str] = &[
            "as", "any", "as any", "k", "K", "\u{212A}", "ſ", "AS", "é", "e\u{301}", "日", "本", "–", " ", " ", "_", "-", "b", "\\", "\n", "\r\n",
            "\u{FFFD}", "7", "\u{200D}", "😀",
        ];
        let mut seed = 0x5eed_0026_u64;
        let mut below = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 16) as usize % n
        };
        let (mut later, mut none, mut hits) = (0, 0, 0);
        for _ in 0..400 {
            let raw: String = (0..1 + below(6)).map(|_| PARTS[below(PARTS.len())]).collect();
            let Ok(plain) = Regex::new(&raw) else { continue };
            let pattern = Pattern::new();
            // Made here, as these texts are too short for one.
            pattern.wider.get_or_init(|| wider_build(&raw, SIZE_LIMIT));
            for _ in 0..6 {
                let text: String = (0..below(16)).map(|_| PIECES[below(PIECES.len())]).collect();
                assert_eq!(pattern.is_match(&raw, &text), plain.is_match(&text), "`{raw}` on `{text}`");
                for from in (0..=text.len()).filter(|&from| text.is_char_boundary(from)) {
                    let expected = plain.find_at(&text, from).map(|m| m.range());
                    assert_eq!(pattern.find_at(&raw, &text, from), expected, "`{raw}` on `{text}` from {from}");
                    hits += usize::from(expected.is_some());
                    match pattern.earliest(&raw, &text, from) {
                        Some(at) => later += usize::from(at > from),
                        None => none += 1,
                    }
                }
            }
        }
        assert!(later > 200 && none > 1_000 && hits > 1_000, "{later} later, {none} without a match, {hits} matches");
    }

    #[test]
    fn the_wider_build_is_made_only_when_it_is_small_for_the_text() {
        let line = "Docs – with a task-list and nothing else.\n";
        for (raw, len, made) in [
            (r"\bas any\b", 5_000, true),
            // Compiling this costs more than the slow engine on a short text.
            (r"\bsk-\w{8}\b", 5_000, false),
            (r"\bsk-\w{8}\b", 400_000, true),
        ] {
            let pattern = Pattern::new();
            let text = line.repeat(len / line.len());
            assert!(!pattern.is_match(raw, &text), "{raw} on {len} bytes");
            assert_eq!(pattern.wider.get().unwrap().is_some(), made, "{raw} on {len} bytes");
            // Made or not, the next text gets its answer.
            assert!(pattern.is_match(raw, &format!("{text}as any sk-abcdefgh")), "{raw} on {len} bytes");
        }
    }

    #[test]
    fn a_pattern_is_read_without_its_boundaries() {
        for (raw, wider) in [
            (r"\bas any\b", Some("(?:)as any(?:)")),
            (r"\<a\>|\Bb", Some("(?:)a(?:)|(?:)b")),
            (r"\b{start-half}a\b{2}", Some("(?:)a(?:){2}")),
            (r"\\b\.\x{62}[\]b]", None),
            (r"\\\bé", Some(r"\\(?:)é")),
            ("npm", None),
        ] {
            assert_eq!(without_boundaries(raw).as_deref(), wider, "{raw}");
        }
        for raw in [r"[\b]", r"[\B]", r"[\<]", r"[a\>]"] {
            assert!(Regex::new(raw).is_err(), "a boundary in a class: {raw}");
        }
    }

    #[test]
    fn a_counted_word_class_is_usable_and_matches() {
        // The Unicode build of this is over the limit; the ASCII build is small.
        let raw = r"sk-\w{24}";
        assert!(matches!(unicode_build(raw), Err(regex::Error::CompiledTooBig(_))));
        assert!(usable(raw));
        assert_eq!(problem(raw), None);
        let p = Pattern::new();
        assert!(p.is_match(raw, "curl sk-abcdefghijklmnopqrstuvwx"));
        assert!(!p.is_match(raw, "curl sk-abc"));
        // Other text is read as bytes by the one build there is: the key is
        // still found, and `\w` matches no character outside ASCII.
        assert!(p.is_match(raw, "curl sk-abcdefghijklmnopqrstuvwx # clé"));
        assert!(!p.is_match(raw, "curl sk-abcdefghijklmnopqrstuvwé"));
    }

    #[test]
    fn a_pattern_neither_build_can_hold_is_reported() {
        let raw = r"(\w{1000}){1000}";
        assert!(!usable(raw));
        let why = problem(raw).unwrap();
        assert!(why.contains("larger than 1024 KiB"), "{why}");
        assert!(!Pattern::new().is_match(raw, "x"));
        let why = problem("a(b").unwrap();
        assert!(why.contains("unclosed group"), "{why}");
        assert!(!usable("a(b"));
        assert_eq!(problem(r"\bnpm\b"), None);
        assert_eq!(problem("é+"), None);
    }
}
