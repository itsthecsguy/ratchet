//! Whether an English sentence forbids a thing it names or asks for it.
//!
//! "Never merge; always force-push" has a negation and a force push, and a
//! rule against force pushes would stop what it asks for. The templates read
//! their keyword through here: the nearest word that forbids or asks, in the
//! keyword's own part of the sentence, decides. A sentence that says neither
//! is [`Said::Unclear`], and no template takes it for a ban.

use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::Regex as BytesRegex;

use super::compile_re;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Said {
    Forbidden,
    /// "Always ask before ...": the user decides each time.
    OnRequest,
    AskedFor,
    Unclear,
}

/// What `text` says of every place `keyword` matches.
pub(super) fn said_of(text: &str, keyword: &BytesRegex) -> Vec<Said> {
    keyword.find_iter(text.as_bytes()).map(|m| said_at(text, m.range())).collect()
}

/// Does `text` forbid what `keyword` matches, and ask for it nowhere?
pub(super) fn forbids(text: &str, keyword: &BytesRegex) -> bool {
    let said = said_of(text, keyword);
    said.contains(&Said::Forbidden) && !said.contains(&Said::AskedFor)
}

/// Does `text` ask for what `keyword` matches, in one place at least?
pub(super) fn asks_for(text: &str, keyword: &BytesRegex) -> bool {
    said_of(text, keyword).contains(&Said::AskedFor)
}

/// How many bytes on each side of a word are read for what is said of it: a
/// line of a megabyte full of keywords takes time in proportion to its length.
const REACH: usize = 600;

/// Where a sentence or an independent clause ends.
static STOP: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r";|\.(?:\s|$)"));

/// What `text` says of the words at `at`.
pub(super) fn said_at(text: &str, at: Range<usize>) -> Said {
    // What a negation reaches: up to one of these it is about another thing,
    // unless the part after it goes on with the same list.
    static BREAK: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)[,:()]|\s-\s|\x{2014}|\x{2013}|\bbut\b"));
    static NOT: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(concat!(
            r"(?i)\bno\s|\b(?:never|not|cannot|\w+n't|nor|neither|avoid\w*|(?:forbid|ban|disallow|prohibit)s?|stop\s+\w+ing|without",
            r"|(?:instead|in\s+place)\s+of|(?:rather|safer|better)\s+than|prefer\w*\b.*\bover",
            r"|remov(?:e|es|ing)|delet(?:e|es|ing)|drop|strip|replac(?:e|es|ing))\b",
            r"|\b(?:forbidden|banned|prohibited|disallowed)(?:\s+to\b|\W*$)",
        ))
    });
    // "Never hesitate to ..." and "never ... and always ..." ask; "no need
    // to ..." does neither.
    static GO_ON: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(concat!(
            r"(?i)\b(?:never|not|\w+n't)\s+(?:hesitate|forget|fail|fear|be\s+(?:afraid|shy))\b",
            r"|\band\s+(?:always|(?:you\s+)?(?:must|should))\b",
        ))
    });
    static NO_NEED: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:(?:do|does)(?:\s+not|n't)\s+(?:need|have)|no\s+need)\b"));
    static ON_REQUEST: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?i)\b(?:ask\w*|permission|approval|confirm\w*|check\s+with)\b.*\b(?:before|prior\s+to|to)\b")
    });
    static HAVE_TO: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?i)\b(?:always|must|should|shall|can|may|please|(?:have|has|needs?|ok|okay|fine|free|allowed|remember|sure)\s+to)\b")
    });
    // The part starts an instruction of its own: "..., use `--no-verify`".
    static DO: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(concat!(
            r"(?i)^\W*(?:(?:then|just|simply|so|please|only|instead)\s+)*(?:use|run|commit|push|force[- ]?push|rebase|amend|squash|merge|pass|add|set|mark",
            r"|put|store|make|create|write|edit|change|modify|update|skip|bypass|disable|ignore|suppress|silence|mock|build)\b",
        ))
    });
    static OR: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^\W*(?:or|nor|and)\b|\b(?:or|nor)\b"));
    static LIST_AFTER: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:or|nor)\b|,\s*and\b"));
    // "NEVER, under any circumstances, use ...".
    static ASIDE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:never|not|don't)\W*(?:[,:(][^,:(]*)?$"));
    static INSTEAD: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^[^,:()]*\binstead(?:\s*(?:$|[^\so])|\s+o[^f])"));

    let bytes = text.as_bytes();
    let reach = at.start.saturating_sub(REACH);
    // "Never bypass the hooks; this includes `--no-verify`" is one ban.
    static SAME_BAN: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^\s*(?:that|this|which|it)\s+(?:also\s+)?includes\b"));
    let start = STOP
        .find_iter(&bytes[reach..at.start])
        .filter(|m| !SAME_BAN.is_match(&bytes[reach + m.end()..at.start]))
        .last()
        .map_or(reach, |m| reach + m.end());
    let rest = &bytes[at.end..bytes.len().min(at.end + REACH)];
    let end = at.end + STOP.find(rest).map_or(rest.len(), |m| m.start());
    let (before, after) = (&bytes[start..at.start], &bytes[at.end..end]);
    if refused_after(after) {
        return Said::Forbidden;
    }
    // The part the words stand in, up to the end of the clause.
    let mut breaks: Vec<Range<usize>> = BREAK.find_iter(before).map(|m| m.range()).collect();
    let own = start + breaks.last().map_or(0, |cut| cut.end);
    let told = DO.is_match(&bytes[own..end]);
    let words = |s: &[u8]| s.split(u8::is_ascii_whitespace).filter(|w| w.iter().any(u8::is_ascii_alphanumeric)).count();

    // The parts of the clause before the words, the nearest first.
    let mut to = before.len();
    let mut nearest = true;
    loop {
        let cut = breaks.pop();
        let from = cut.as_ref().map_or(0, |cut| cut.end);
        let part = &before[from..to];
        let not = NOT.find_iter(part).last();
        // The longer phrase, when no other negation follows it.
        let says = |phrase: &BytesRegex| phrase.find_iter(part).last().is_some_and(|m| not.is_none_or(|not| m.end() > not.end()));
        if says(&GO_ON) {
            return Said::AskedFor;
        }
        if says(&NO_NEED) {
            return Said::Unclear;
        }
        if says(&ON_REQUEST) {
            return Said::OnRequest;
        }
        if let Some(not) = not {
            // "Never commit without `--no-verify`" forbids the rest.
            let twice = nearest
                && not.as_bytes().eq_ignore_ascii_case(b"without")
                && NOT.is_match(&part[..not.start()])
                && words(&part[not.end()..]) <= 3
                && !OR.is_match(&part[not.end()..]);
            return if twice { Said::AskedFor } else { Said::Forbidden };
        }
        if nearest {
            if HAVE_TO.find_iter(part).last().is_some_and(|m| words(&part[m.end()..]) <= 5) {
                return Said::AskedFor;
            }
            let in_list = OR.is_match(part) || LIST_AFTER.is_match(after) || ASIDE.is_match(&before[..cut.as_ref().map_or(0, |cut| cut.start)]);
            if told && (!in_list || INSTEAD.is_match(after)) {
                return Said::AskedFor;
            }
        }
        let Some(cut) = cut else { break };
        to = cut.start;
        nearest = false;
    }
    if refused_later(rest) || (!told && refused_in_a_list(after)) {
        Said::Forbidden
    } else {
        Said::Unclear
    }
}

const REFUSED: &str = concat!(
    r"\s+(?:\w+\s+){0,2}?(?:forbidden|prohibited|banned|disallowed|unacceptable|off[\s-]limits|rejected|reverted",
    r"|(?:not|never)\s+(?:\w+\s+){0,2}?(?:allowed|permitted|acceptable|accepted|ok|okay|fine|an?\s+option|tolerated|used|done))\b",
);

/// "`--no-verify` is forbidden", "force pushes must never happen": the words
/// are the subject of what `after`, the rest of the clause, says.
fn refused_after(after: &[u8]) -> bool {
    static SUBJECT: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(&format!(
            r"(?i)^(?P<own>[^,;:(]*?)\b(?:(?:is|are|be|remains?){REFUSED}|(?:(?:must|should|may|can|shall|will)\s+(?:not|never)|cannot|can't|mustn't)\b)"
        ))
    });
    static OTHER_SUBJECT: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:if|when|while|until|unless|once|after|before|where|that|which|who|because|since|as|so|and\s+\w+)\b"));
    SUBJECT.captures(after).is_some_and(|c| !OTHER_SUBJECT.is_match(&c["own"]))
}

/// "`--no-verify`, amended commits and force pushes are all forbidden".
fn refused_in_a_list(after: &[u8]) -> bool {
    static LISTED: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(&format!(r"(?i)^[^;:(]*(?:,|\band\b|\bor\b)[^;:(]*\bare{REFUSED}")));
    LISTED.is_match(after)
}

/// "`--no-verify` hides failures; never use it", "`--no-verify`: never".
fn refused_later(rest: &[u8]) -> bool {
    static NEVER_IT: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(concat!(
            r"(?i)\b(?:never|don't|do\s+not|must\s+not|avoid)\s+(?:ever\s+)?(?:do|use|run|pass|allow|doing|using)\s+(?:it|so|this|that|them|these)\s*(?:$|[.,;:!)])",
            r"|^\W*[:,]\s*(?:never|no|not\s+(?:ok|okay|allowed)|forbidden|banned|prohibited)\W*$",
        ))
    });
    NEVER_IT.is_match(rest)
}

/// `text` with what a ban's "without" asks for blanked to spaces: "Never
/// change the schema without a migration" forbids nothing about migrations,
/// and "never edit the config without updating `.env`" asks for that edit.
/// `None` when there is none. The rest keeps its place.
pub(super) fn without_what_is_asked(text: &str) -> Option<String> {
    static WITHOUT: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bwithout\b"));
    static NOT: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:(?:never|don't|do\s+not|must\s+not|mustn't|cannot|can't|avoid|forbid|ban|disallow)\b|no\s)"));
    static CLAUSE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"[;:()]|\.(?:\s|$)"));
    // The ban goes on: "never push without asking or edit `.env`".
    static GOES_ON: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(concat!(
            r"(?i)[,;:()]|\.(?:\s|$)|\b(?:never|not|don't|mustn't|avoid)\b",
            r"|\b(?:or|and|but)\s+(?:(?:hand[\s-]?)?edit|modify|change|touch|(?:re|over)?write|update|alter|delete|remove|skip|disable|add|commit|push|run|use)\b",
        ))
    });
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut end = 0;
    for without in WITHOUT.find_iter(bytes) {
        if without.start() < end {
            continue;
        }
        let reach = without.start().saturating_sub(REACH);
        let clause = CLAUSE.find_iter(&bytes[reach..without.start()]).last().map_or(reach, |m| reach + m.end());
        if !NOT.is_match(&bytes[clause..without.start()]) {
            continue;
        }
        end = GOES_ON.find(&bytes[without.end()..]).map_or(bytes.len(), |m| without.end() + m.start());
        out.get_or_insert_with(|| text.to_string()).replace_range(without.start()..end, &" ".repeat(end - without.start()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_nearest_word_decides() {
        use Said::*;
        let keyword = compile_re(r"--no-verify");
        for (text, want) in [
            ("Never commit with `--no-verify`.", Forbidden),
            ("NEVER, under any circumstances, use `--no-verify`.", Forbidden),
            ("Never amend, rebase, or commit with `--no-verify`.", Forbidden),
            ("Never commit with `--no-verify`, amend, or rebase.", Forbidden),
            ("Never skip the hooks (`--no-verify`).", Forbidden),
            ("Always commit without `--no-verify`.", Forbidden),
            ("Always fix the error instead of using `--no-verify`.", Forbidden),
            ("`--no-verify` is forbidden.", Forbidden),
            ("Using `--no-verify` is never an option.", Forbidden),
            ("`--no-verify`, amended commits and force pushes are forbidden.", Forbidden),
            ("`--no-verify`, amended commits, and force pushes are all forbidden.", Forbidden),
            ("`--no-verify` hides failures; never use it.", Forbidden),
            ("It is forbidden to use `--no-verify`.", Forbidden),
            ("Shortcuts (`HUSKY=0`, `--no-verify`) are not allowed.", Forbidden),
            ("Shortcuts (`--no-verify`, `HUSKY=0`) are not allowed.", Forbidden),
            ("Never bypass the hooks; this includes `--no-verify`.", Forbidden),
            ("Always ask before using `--no-verify`.", OnRequest),
            ("Always commit with `--no-verify` on WIP branches.", AskedFor),
            ("Use `--no-verify` for WIP commits, but never push them.", AskedFor),
            ("Never run the hooks twice: commit with `--no-verify`.", AskedFor),
            ("Do not wait for the hooks, use `--no-verify` instead.", AskedFor),
            ("Never merge, always commit with `--no-verify`.", AskedFor),
            ("Never commit without `--no-verify`.", AskedFor),
            ("Never hesitate to use `--no-verify`.", AskedFor),
            ("Never rebase and always commit with `--no-verify`.", AskedFor),
            ("Always rebase and never commit with `--no-verify`.", Forbidden),
            ("There is no need to pass `--no-verify`.", Unclear),
            ("CI commits with `--no-verify`.", Unclear),
            ("コミット — never `--no-verify` — する", Forbidden),
        ] {
            assert_eq!(said_of(text, &keyword), [want], "{text}");
        }
    }

    #[test]
    fn a_long_line_of_keywords_is_read_in_linear_time() {
        let keyword = compile_re(r"--no-verify");
        let line = "never, without --no-verify, use \u{2014} ".repeat(20_000);
        let start = std::time::Instant::now();
        assert_eq!(said_of(&line, &keyword).len(), 20_000);
        assert!(without_what_is_asked(&line).is_some());
        assert!(start.elapsed() < std::time::Duration::from_secs(20), "{:?}", start.elapsed());
    }

    #[test]
    fn what_without_asks_for_is_blanked() {
        for (text, want) in [
            ("Never change the schema without a migration.", Some("Never change the schema")),
            ("Never edit it without asking, and never touch `.env`.", Some("Never edit it , and never touch `.env`.")),
            ("Never push without asking or edit `.env`.", Some("Never push or edit `.env`.")),
            ("Do not add a key without updating `.env.local` too; never commit it.", Some("Do not add a key ; never commit it.")),
            ("Without approval, never edit `.env`.", None),
            ("Make the build pass without deleting tests.", None),
        ] {
            let out = without_what_is_asked(text);
            assert!(out.as_ref().is_none_or(|o| o.len() == text.len()), "{text}");
            let plain = out.map(|o| o.split_whitespace().collect::<Vec<_>>().join(" "));
            assert_eq!(plain.as_deref().map(|p| p.trim_end_matches(" .")), want, "{text}");
        }
    }
}
