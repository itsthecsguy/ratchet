//! Guidance prose: frontmatter and normative sentence splitting, used by
//! `ratchet init`. Guidance files are never modified.

/// One sentence of a guidance file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sentence {
    /// Repo-relative path of the guidance file.
    pub source: String,
    /// 1-based line where the sentence starts.
    pub line: u32,
    /// The sentence exactly as written in the file (a verbatim substring on
    /// one line, usable as `from.quote`).
    pub text: String,
    /// Nearest markdown heading above it, without the `#` marks.
    pub heading: Option<String>,
    /// Contains a normative marker: always, never, must, don't / do not,
    /// only, no <noun>, use <x>, ... (imperative guidance).
    pub normative: bool,
    /// Contains a hedge: prefer, usually, should, try to, when possible.
    /// Proposals from hedged sentences are capped at `warn`.
    pub hedged: bool,
    /// Covered by `<!-- ratchet: advice -->`: neither of the two, on purpose.
    pub advice: bool,
}

/// Splits `---` YAML frontmatter from a markdown document: returns
/// `(frontmatter_text, body, body_first_line)` where `body_first_line` is the
/// 1-based line number of the first body line. No frontmatter gives
/// `(None, text, 1)`.
pub fn split_frontmatter(text: &str) -> (Option<&str>, &str, u32) {
    let mut lines = text.split_inclusive('\n');
    let Some(first) = lines.next() else { return (None, text, 1) };
    if first.trim_end() != "---" {
        return (None, text, 1);
    }
    let start = first.len();
    let mut offset = start;
    let mut number = 1u32;
    for line in lines {
        number += 1;
        if matches!(line.trim_end(), "---" | "...") {
            return (Some(&text[start..offset]), &text[offset + line.len()..], number + 1);
        }
        offset += line.len();
    }
    (None, text, 1)
}

/// Words that make a sentence a rule wherever they appear.
const NORMATIVE_WORDS: &[&str] = &[
    "always", "never", "must", "mustn't", "don't", "dont", "doesn't", "only", "shall", "required", "forbidden",
    "cannot", "can't", "disallowed", "prohibited", "mandatory", "avoid",
];

/// Imperative verbs (and `no`) that make a sentence a rule when it starts
/// with one.
const IMPERATIVE_STARTS: &[&str] = &[
    "add", "avoid", "call", "check", "commit", "ensure", "follow", "format", "import", "keep", "make", "name",
    "no", "pass", "put", "run", "take", "test", "use", "write",
];

/// Imperatives of two words. "Sign" alone also starts "Sign in at ...",
/// which is no rule.
const IMPERATIVE_PAIRS: &[[&str; 2]] = &[["sign", "off"]];

/// Imperatives that make a rule of what has to be asked for "before" a step.
/// Without one ("Ask questions in the forum") they are no rule.
const ASKING_STARTS: &[&str] = &["ask", "confirm", "get", "obtain", "request", "stop", "wait"];

/// Imperatives after "Before committing, ...".
const BEFORE_THAT: &[&str] = &["check", "ensure", "make", "run"];

/// Words that soften a rule.
const HEDGE_WORDS: &[&str] = &[
    "prefer", "preferably", "preferred", "usually", "should", "shouldn't", "generally", "ideally", "typically",
    "consider", "recommended", "normally", "try", "might", "optionally",
];

/// Phrases that soften a rule.
const HEDGE_PHRASES: &[&str] =
    &["when possible", "where possible", "if possible", "as a rule of thumb", "if time permits", "may want", "unless necessary"];

/// Phrases that make a sentence a rule.
const NORMATIVE_PHRASES: &[&str] = &["do not", "may not", "not allowed", "make sure", "has to", "have to"];

fn words(text: &str) -> Vec<String> {
    text.to_lowercase()
        .replace(['\u{2019}', '\u{2018}', '\u{2BC}'], "'")
        .split(|c: char| !(c.is_alphanumeric() || c == '\''))
        .filter(|w| !w.is_empty())
        .map(|w| w.trim_matches('\'').to_owned())
        .filter(|w| !w.is_empty())
        .collect()
}

fn classify(text: &str) -> (bool, bool) {
    let (normative, hedged) = classify_english(text);
    let (ja_normative, ja_hedged) = crate::ja::classify(text);
    (normative || ja_normative, hedged || ja_hedged)
}

fn classify_english(text: &str) -> (bool, bool) {
    let words = words(text);
    let joined = words.join(" ");
    let has_phrase = |phrases: &[&str]| {
        phrases.iter().any(|p| joined == *p || joined.starts_with(&format!("{p} ")) || joined.ends_with(&format!(" {p}")) || joined.contains(&format!(" {p} ")))
    };
    let hedged = words.iter().any(|w| HEDGE_WORDS.contains(&w.as_str())) || has_phrase(HEDGE_PHRASES);
    let normative = hedged
        || words.iter().any(|w| NORMATIVE_WORDS.contains(&w.as_str()))
        || has_phrase(NORMATIVE_PHRASES)
        || starts_with_imperative(text, &words);
    (normative, hedged)
}

/// "Run the tests", "Please run the tests", "Sign off every commit", "Ask
/// before pushing", "Before committing, run the tests".
fn starts_with_imperative(text: &str, words: &[String]) -> bool {
    let words = match words {
        [first, rest @ ..] if first == "please" => rest,
        all => all,
    };
    match words {
        [] => false,
        [a, b, ..] if IMPERATIVE_PAIRS.contains(&[a.as_str(), b.as_str()]) => true,
        [first, ..] if IMPERATIVE_STARTS.contains(&first.as_str()) => true,
        [first, rest @ ..] if ASKING_STARTS.contains(&first.as_str()) => rest.iter().any(|w| w == "before" || w == "prior"),
        // What to do comes after the comma, and the first comma may be one of
        // a list ("Before committing, pushing or tagging, run the tests").
        [first, ..] if first == "before" => text.match_indices(',').any(|(at, _)| {
            let then = self::words(&text[at + 1..]);
            let then = match then.as_slice() {
                [first, rest @ ..] if first == "please" => rest,
                all => all,
            };
            then.first().is_some_and(|w| BEFORE_THAT.contains(&w.as_str()) || ASKING_STARTS.contains(&w.as_str()))
        }),
        _ => false,
    }
}

/// Byte length of a list marker, blockquote mark or task box at the start of
/// `s` (leading spaces included).
fn marker_len(s: &str) -> usize {
    let mut at = 0;
    loop {
        let rest = &s[at..];
        let trimmed = rest.trim_start_matches([' ', '\t']);
        let lead = rest.len() - trimmed.len();
        let digits = trimmed.len() - trimmed.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let after_digits = &trimmed[digits..];
        let step = if trimmed.starts_with("- ") || trimmed.starts_with("* ") || trimmed.starts_with("+ ") || trimmed.starts_with("> ") {
            2
        } else if trimmed.starts_with("[ ] ") || trimmed.starts_with("[x] ") || trimmed.starts_with("[X] ") {
            4
        } else if digits > 0 && digits <= 3 && (after_digits.starts_with(". ") || after_digits.starts_with(") ")) {
            digits + 2
        } else {
            return at + lead;
        };
        at += lead + step;
    }
}

/// Abbreviations whose full stop does not end a sentence.
fn ends_with_abbreviation(before: &str) -> bool {
    let lower = before.to_ascii_lowercase();
    ["e.g", "i.e", "etc", "vs", "cf", "approx"].iter().any(|a| {
        lower.strip_suffix(a).is_some_and(|rest| rest.chars().next_back().is_none_or(|c| !c.is_alphanumeric()))
    })
}

/// Splits one line of prose into `(byte offset, sentence)` pieces.
fn split_line(line: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut in_code = false;
    let mut depth = 0usize;
    let bytes = line.as_bytes();
    let mut iter = line.char_indices().peekable();
    while let Some((i, c)) = iter.next() {
        match c {
            '`' => in_code = !in_code,
            '(' | '（' | '「' | '『' if !in_code => depth += 1,
            ')' | '）' | '」' | '』' if !in_code => depth = depth.saturating_sub(1),
            // Japanese full stops need no space after them.
            '。' | '！' | '？' if !in_code && depth == 0 => {
                let mut end = i + c.len_utf8();
                while end < bytes.len() && matches!(bytes[end], b'"' | b'\'' | b')' | b']' | b'*' | b'_') {
                    end += 1;
                }
                out.push((start, &line[start..end]));
                while iter.peek().is_some_and(|(k, _)| *k < end) {
                    iter.next();
                }
                start = end;
            }
            '.' | '!' | '?' if !in_code && depth == 0 => {
                // Closing quotes, brackets and emphasis stay with the sentence.
                let mut end = i + 1;
                while end < bytes.len() && matches!(bytes[end], b'"' | b'\'' | b')' | b']' | b'*' | b'_') {
                    end += 1;
                }
                let at_end = end >= bytes.len() || bytes[end] == b' ' || bytes[end] == b'\t';
                if !at_end || (c == '.' && ends_with_abbreviation(&line[start..i])) {
                    continue;
                }
                out.push((start, &line[start..end]));
                while iter.peek().is_some_and(|(k, _)| *k < end) {
                    iter.next();
                }
                start = end;
            }
            _ => {}
        }
    }
    if start < line.len() {
        out.push((start, &line[start..]));
    }
    out
}

/// Splits a guidance file into sentences, in file order. Skips frontmatter,
/// fenced code blocks and headings; list markers are removed; a sentence
/// ends at `.`, `!`, `?` followed by space or end of line, or at the end of
/// a line (sentences do not span lines, so quotes stay verbatim).
/// A sentence that `<!-- ratchet: advice -->` covers is neither normative
/// nor hedged, as lint reads it: the marker covers the whole file before
/// the first heading, and elsewhere up to the next heading of its own
/// section's level or higher. Deterministic.
pub fn split_sentences(source: &str, text: &str) -> Vec<Sentence> {
    let (_, body, first_line) = split_frontmatter(text);
    let mut out = Vec::new();
    let mut heading: Option<String> = None;
    let mut fence: Option<&str> = None;
    let mut in_comment = false;
    // The level of the current section's heading (0 before the first), and
    // the level whose next heading ends the advice marker's cover.
    let mut level = 0usize;
    let mut advice: Option<usize> = None;
    for (n, raw) in body.lines().enumerate() {
        let number = first_line + n as u32;
        let line = raw.trim_end();
        let trimmed = line.trim_start();
        if let Some(mark) = fence {
            if trimmed.starts_with(mark) {
                fence = None;
            }
            continue;
        }
        if trimmed.starts_with("```") {
            fence = Some("```");
            continue;
        }
        if trimmed.starts_with("~~~") {
            fence = Some("~~~");
            continue;
        }
        if in_comment {
            in_comment = !trimmed.contains("-->");
            continue;
        }
        if trimmed == ratchet_core::skill::ADVICE_MARKER {
            advice = Some(advice.map_or(level, |l| l.min(level)));
            continue;
        }
        if trimmed.starts_with("<!--") {
            in_comment = !trimmed.contains("-->");
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('|') || trimmed.starts_with('<') {
            continue;
        }
        if trimmed.starts_with('#') {
            level = trimmed.len() - trimmed.trim_start_matches('#').len();
            if advice.is_some_and(|l| l > 0 && level <= l) {
                advice = None;
            }
            let title = trimmed.trim_start_matches('#').trim().trim_end_matches('#').trim();
            if !title.is_empty() {
                heading = Some(title.to_owned());
            }
            continue;
        }
        if trimmed.chars().all(|c| matches!(c, '-' | '=' | '*' | '_' | ' ')) {
            continue; // rules and setext underlines
        }
        let prose = &line[marker_len(line)..];
        for (_, piece) in split_line(prose) {
            let sentence = piece.trim();
            if sentence.chars().filter(|c| c.is_alphabetic()).count() < 3 {
                continue;
            }
            let (normative, hedged) = if advice.is_some() { (false, false) } else { classify(sentence) };
            out.push(Sentence {
                source: source.to_owned(),
                line: number,
                text: sentence.to_owned(),
                heading: heading.clone(),
                normative,
                hedged,
                advice: advice.is_some(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SKILL: &str = include_str!("../../../examples/ts-service/.claude/skills/ts-service/SKILL.md");

    #[test]
    fn frontmatter() {
        let (front, body, line) = split_frontmatter("---\nname: x\npaths: [a]\n---\n# Title\nBody\n");
        assert_eq!(front, Some("name: x\npaths: [a]\n"));
        assert_eq!(body, "# Title\nBody\n");
        assert_eq!(line, 5);
        assert_eq!(split_frontmatter("# Title\n---\n"), (None, "# Title\n---\n", 1));
        assert_eq!(split_frontmatter("---\nnever closed\n"), (None, "---\nnever closed\n", 1));
        assert_eq!(split_frontmatter(""), (None, "", 1));
        assert_eq!(split_frontmatter("---\r\na: 1\r\n---\r\nBody"), (Some("a: 1\r\n"), "Body", 4));
    }

    #[test]
    fn example_skill_sentences() {
        let got = split_sentences(".claude/skills/ts-service/SKILL.md", SKILL);
        let brief: Vec<(u32, &str, Option<&str>)> =
            got.iter().map(|s| (s.line, s.text.as_str(), s.heading.as_deref())).collect();
        assert_eq!(
            &brief[..5],
            &[
                (8, "Always use pnpm.", Some("Tooling")),
                (8, "Never run npm, npx or yarn.", Some("Tooling")),
                (11, "Domain code must never read the system clock.", Some("Time")),
                (11, "Take `clock: Clock` from @app/core/clock", Some("Time")),
                (12, "and call `clock.now()`.", Some("Time")),
            ]
        );
        // Every sentence is a verbatim part of its line.
        let lines: Vec<&str> = SKILL.lines().collect();
        for s in &got {
            assert!(lines[s.line as usize - 1].contains(&s.text), "{s:?}");
            assert_eq!(s.source, ".claude/skills/ts-service/SKILL.md");
        }
        let find = |needle: &str| got.iter().find(|s| s.text.contains(needle)).unwrap();
        assert!(find("Don't use vi.mock").normative);
        assert_eq!(find("Don't use vi.mock").text, "Don't use vi.mock or jest.mock.");
        assert!(find("Never edit a migration").normative);
        assert_eq!(find("After your last change").line, 21);
        assert!(find("After your last change").normative && !find("After your last change").hedged);
        assert!(find("Name classes after the domain").normative);
        assert!(!got.iter().any(|s| s.text.contains("description:")));
    }

    #[test]
    fn markdown_structure_is_skipped() {
        let text = "# Rules\n\n- Use tabs. Prefer short lines when possible.\n  1. We usually deploy on Fridays\n> [ ] Never force-push!\n\n```sh\nNever run this. It is code.\n```\n<!-- Never read\nthis comment. -->\n| Never | a table |\n---\nSee e.g. the docs (they are long. Really). Done?\nThis file documents the layout.\n";
        let got = split_sentences("AGENTS.md", text);
        let brief: Vec<(u32, &str, bool, bool)> =
            got.iter().map(|s| (s.line, s.text.as_str(), s.normative, s.hedged)).collect();
        assert_eq!(
            brief,
            vec![
                (3, "Use tabs.", true, false),
                (3, "Prefer short lines when possible.", true, true),
                (4, "We usually deploy on Fridays", true, true),
                (5, "Never force-push!", true, false),
                (14, "See e.g. the docs (they are long. Really).", false, false),
                (14, "Done?", false, false),
                (15, "This file documents the layout.", false, false),
            ]
        );
        assert!(got.iter().all(|s| s.heading.as_deref() == Some("Rules")));
        assert_eq!(split_sentences("AGENTS.md", text), got);
    }

    #[test]
    fn normative_markers() {
        for text in ["You must not commit secrets.", "Do not edit generated files.", "No default exports.", "Tests are required.", "Don’t mock the database.", "Don\u{2018}t mock the database.", "Don\u{2BC}t mock the database.", "Sign off every commit.", "Sign-off all commits.", "Please run the tests.", "Please sign off your commits.", "Ask before pushing.", "Please ask the user before you commit.", "Stop and wait for approval prior to pushing.", "Before committing, run the tests.", "Before committing, pushing or tagging, run the tests.", "Before you push, please ask me."] {
            assert_eq!(classify(text), (true, false), "{text}");
        }
        for text in ["You should run the linter.", "Try to keep functions small.", "Typically one class per file."] {
            assert_eq!(classify(text), (true, true), "{text}");
        }
        for text in ["The API lives in services/api.", "Nothing to see here.", "Musty rooms are onlyish.", "Sign in at example.com.", "Please see the docs.", "Please", "Sign", "Ask", "Ask questions in the forum.", "Get the token from the vault.", "Before 2.0, the API was different.", "Before", "Before that,"] {
            assert_eq!(classify(text), (false, false), "{text}");
        }
    }

    /// Prose that `<!-- ratchet: advice -->` covers is not a claim for
    /// init either: the marker covers its section and the sections under it,
    /// or the whole file before the first heading.
    #[test]
    fn the_advice_marker_makes_the_prose_it_covers_not_a_claim() {
        let text = "# Project\n\nNever run `make a`.\n\n## Release\n\n<!-- ratchet: advice -->\nNever run `make b`.\n\n### Steps\n\nNever run `make c`.\n\n## Deploy\n\nNever run `make d`.\n";
        let normative: Vec<(u32, bool)> = split_sentences("CLAUDE.md", text).iter().map(|s| (s.line, s.normative || s.hedged)).collect();
        assert_eq!(normative, [(3, true), (8, false), (12, false), (16, true)]);
        let whole = "<!-- ratchet: advice -->\n# A\n\nNever run `make a`.\n\n## B\n\nYou should never run `make b`.\n";
        assert!(split_sentences("CLAUDE.md", whole).iter().all(|s| !s.normative && !s.hedged));
        // In a fence or a comment it is text, not a marker.
        let fenced = "# A\n\n```md\n<!-- ratchet: advice -->\n```\n\nNever run `make a`.\n";
        assert!(split_sentences("CLAUDE.md", fenced).iter().all(|s| s.normative));
    }

    #[test]
    fn japanese_sentences() {
        let text = "## 規則\n- **変更履歴は必ず先頭に書く。** 古い節は消さない（「履歴。」に残す）。\n- push を忘れない\n";
        let sentences = split_sentences("CLAUDE.md", text);
        let got: Vec<(u32, &str, bool)> = sentences.iter().map(|s| (s.line, s.text.as_str(), s.normative)).collect();
        assert_eq!(
            got,
            vec![
                (2, "**変更履歴は必ず先頭に書く。**", true),
                (2, "古い節は消さない（「履歴。」に残す）。", true),
                (3, "push を忘れない", true),
            ]
        );
        let quoted: Vec<String> = split_line("\"ルール1。\" 必ずルール2を守る。").iter().map(|(_, s)| s.trim().to_owned()).collect();
        assert_eq!(quoted, ["\"ルール1。\"", "必ずルール2を守る。"]);
    }
}
