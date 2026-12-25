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

use super::{compile_re, templates::ascii_apostrophes};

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

/// Does `text` tell the reader to use what `keyword` matches, in so many
/// words, and forbid it nowhere? "Always check for `.only`" and "announce
/// force-pushes" do not. Of a keyword with `several` things in it, only a ban
/// on the same one counts: "never use `.only`, mark it `.skip`" asks for one.
pub(super) fn asks_plainly(text: &str, keyword: &BytesRegex, several: bool) -> bool {
    static USE: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(concat!(
            r"(?i)\b(?:use|using|pass|add|with|via|put|set|mark|run|commit|push)\b[^\w]*(?:[^\s]+\s+){0,3}[`'\x22(*\w]*$",
            // The keyword is the verb: "always force-push", "then skip the hooks".
            r"|(?:^|[,:(]|\b(?:always|must|should|can|may|to|then|and|please|just|only|simply|instead))\W*$",
        ))
    });
    let bytes = text.as_bytes();
    let said: Vec<(Range<usize>, Said)> = keyword.find_iter(bytes).map(|m| (m.range(), said_at(text, m.range()))).collect();
    let banned = |at: &Range<usize>| {
        said.iter().any(|(other, said)| *said == Said::Forbidden && (!several || bytes[other.clone()].eq_ignore_ascii_case(&bytes[at.clone()])))
    };
    said.iter().any(|(at, said)| {
        *said == Said::AskedFor && !banned(at) && USE.is_match(&bytes[at.start.saturating_sub(REACH)..at.start])
    })
}

/// How many bytes on each side of a word are read for what is said of it: a
/// line of a megabyte full of keywords takes time in proportion to its length.
const REACH: usize = 600;

/// Where a sentence or an independent clause of `text` ends.
fn stops(text: &[u8]) -> impl Iterator<Item = Range<usize>> + '_ {
    static STOP: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r";|\.(?:\s|$)"));
    STOP.find_iter(text).map(|m| m.range()).filter(|m| !after_abbreviation(&text[..m.start]))
}

/// Does `before`, the text before a full stop, end in "e.g" or the like?
fn after_abbreviation(before: &[u8]) -> bool {
    static ABBREVIATION: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)(?:^|\W)(?:e\.g|i\.e|etc|vs|cf|approx)$"));
    ABBREVIATION.is_match(&before[before.len().saturating_sub(8)..])
}

/// What a line says of the list it introduces.
fn introduces(lead: &[u8]) -> Option<Said> {
    // "Never:", "You must not do:", "What not to do", "Never run".
    const NOT_AT_THE_END: &str = concat!(
        r"^\W*(?:[^,]*,\s*)?(?:(?:you|agents?|we|claude|please|must|should|do|may|can|shall|will|to|what|things?|also|and|the|ai|stuff|commands?|absolutely|strictly|definitely)\W+){0,5}",
        r"(?:never|not|don'?t|dont|cannot|can't|mustn't|shouldn't|avoid(?:ing)?|refrain\s+from|no)\b",
        r"\W*(?:(?:ever|to|do|doing|use|using|run|running|under\s+any\s+circumstances?)\W*){0,4}$",
    );
    // "Forbidden:", "Banned commands", "Things to avoid", "Anti-patterns".
    const A_NAME_FOR_IT: &str = concat!(
        r"^\W*(?:strictly\s+|absolutely\s+)?(?:not\s+allowed|forbidden|banned|prohibited|disallowed|unacceptable|off[- ]limits)",
        r"(?:\W+(?:commands?|actions?|patterns?|flags?|operations?|things?|practices?|git|in|this|the|repo|repository|project|here|code|for|agents?))*\W*$",
        r"|^\W*(?:the\s+following|these|things?|commands?|actions?|flags?|patterns?|practices|what)\b.{0,30}\b(?:avoid|forbidden|banned|prohibited|disallowed|(?:not|never)\s+(?:to\s+)?(?:do|use|run|allowed|permitted|acceptable))\W*$",
        r"|^\W*(?:(?:common|known)\s+)?(?:anti-?patterns?|bad\s+(?:practices?|habits?)|don'?ts)\W*$|\bto\s+avoid\W*$",
    );
    // "Never do any of the following", "do not run these commands".
    const THE_FOLLOWING: &str = concat!(
        r"\b(?:the\s+following|(?:any|all|one|either)\s+of\s+(?:these|those|this)|these|those|do(?:ing)?\s+(?:this|that)|such)",
        r"(?:\s+(?:\w+\s+)?(?:things?|commands?|actions?|patterns?|flags?|practices?|shortcuts?|operations?|tricks?|steps?|files?))?",
        r"(?:\s+(?:ever|here|either|under\s+any\s+circumstances?|in\s+any\s+(?:case|form)|without\s+(?:asking|approval|permission)))?\W*$",
    );
    // What nobody asks for: "never take shortcuts", "never hide failures".
    const A_TRICK: &str = concat!(
        r"\b(?:never|not|don't|dont|cannot|can't|mustn't|avoid|no)\s+(?:ever\s+)?(?:try(?:ing)?\s+to\s+)?(?:",
        r"(?:\w+\s+){0,3}?(?:short-?\s?cuts?|hacks?|work-?arounds?|tricks?)(?:\s+(?:to|in|for|like|when)\b(?:\s+[\w-]+){0,5})?",
        r"|(?:cheat|cut(?:ting)?\s+corners|work(?:ing)?\s+around|circumvent|bypass|evade|sidestep|hid(?:e|ing)|mask|paper(?:ing)?\s+over|game|subvert)(?:ing)?(?:\s+[\w-]+){0,4}",
        r"|rewrit(?:e|ing)\s+(?:[\w-]+\s+){0,3}history|(?:[\w-]+\s+){0,3}(?:destructive|dangerous|risky|unsafe|irreversible)(?:\s+[\w-]+){0,3}",
        r"|(?:skip|disabl|ignor|turn)(?:p?ing|e)?\s+(?:[\w-]+\s+){0,3}(?:checks?|hooks?|verification|validation|safeguards?|guardrails?|gates?)",
        r")\W*$",
    );
    static BAN: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(&format!(r"(?i){NOT_AT_THE_END}|{A_NAME_FOR_IT}|\b(?:never|not|don't|dont|cannot|can't|mustn't|shouldn't|avoid|no)\b[^,;]*{THE_FOLLOWING}|{A_TRICK}"))
    });
    static ASK: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(&format!(r"(?i)\b(?:ask\w*|permission|approval|confirm\w*|check\s+with)\b.*(?:\b(?:first|before(?:\s+(?:you|doing|running|using|any))*)\W*$|\bbefore\b[^,;]*{THE_FOLLOWING})"))
    });
    // "Never skip these steps", "do not push until you did the following".
    static WANTED: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(&format!(concat!(
            r"(?i)(?:\b(?:skip|forget|ignor|break|violat|omit|miss|overlook|neglect|disregard|deviat|fail|leav|remov|delet|chang)\w*\b",
            r"|\b(?:without|until|unless|before|after)\b)[^,;]*{}"
        ), THE_FOLLOWING))
    });
    // "Do's and don'ts" introduces both.
    static BOTH: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:do'?s?|always|allowed|must|ok(?:ay)?)\b\W*(?:(?:and|or|vs\.?)\b)?\W*(?:never|don'?ts?|avoid|must\s+not|forbidden|not\s+allowed)\b"));
    static DO_NOT: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bmust\W+(?:never|not|avoid)\b"));
    let lead = &lead[lead.len().saturating_sub(REACH)..];
    if BOTH.is_match(lead) && !DO_NOT.is_match(lead) {
        return None;
    }
    if ASK.is_match(lead) {
        return Some(Said::OnRequest);
    }
    (BAN.is_match(lead) && !WANTED.is_match(lead)).then_some(Said::Forbidden)
}

/// `text`, a list item, after what introduces its list, when that says what
/// the item does not: "Never: use `--no-verify`".
pub(super) fn below(introduced_by: Option<&str>, text: &str) -> Option<String> {
    let lead = ascii_apostrophes(introduced_by?.trim_end_matches([':', '*', '_', ' ']));
    introduces(lead.as_bytes()).is_some().then(|| format!("{lead}: {text}"))
}

/// Is a verb still about its object after `between`, or does another clause
/// start there: "do not edit `a.yml`, all settings go in `.env`"?
pub(super) fn same_object(between: &str) -> bool {
    static CLAUSE: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(concat!(
            r"(?i)(?:[,(:]|\s-\s|\x{2014}|\x{2013})[^,(:]*\b(?:go(?:es)?|belongs?|lives?|is|are|was|were|has|have|comes?|stays?|only|just|always|instead",
            r"|must|should|can|may|put|keep|store|place|define|let|forget|see|use|run|add|set|make|create|write|edit|change|modify|update|skip|mark|commit|push)\b[^,(:]*$",
            r"|^\W*(?:\w+\W+){0,12}?(?:from|(?:other|rather)\s+than|instead\s+of|besides|outside(?:\s+of)?)\W*$",
            r"|\band\s+(?:forget|fail|neglect|omit)\b",
        ))
    });
    // "Never commit, push or edit `.env`": more verbs of the same ban.
    static LIST: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i),\s*(?:or|nor|and)\s+[^,(:]*$"));
    !CLAUSE.is_match(between.as_bytes()) || LIST.is_match(between.as_bytes())
}

/// Verbs that start an instruction.
const INSTRUCTIONS: &str = concat!(
    "use|run|commit|push|force[- ]?push|rebase|amend|squash|merge|pass|add|set|mark|put|store|make|create|write|edit",
    "|change|modify|update|skip|bypass|disable|ignore|suppress|silence|mock|build",
);

/// What `text` says of the words at `at`.
pub(super) fn said_at(text: &str, at: Range<usize>) -> Said {
    // What a negation reaches: up to one of these it is about another thing,
    // unless the part after it goes on with the same list.
    static BREAK: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)[,:()]|\s-\s|\x{2014}|\x{2013}|\bbut\b"));
    static NOT: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(concat!(
            r"(?i)\bno\s|\b(?:never|not|cannot|\w+n't|nor|neither|avoid\w*|(?:forbid|ban|disallow|prohibit)s?|stop\s+\w+ing|without|refrain\w*",
            r"|(?:instead|in\s+place)\s+of|(?:rather|safer|better)\s+than|prefer\w*\b.*\bover",
            r"|remov(?:e|es|ing)|delet(?:e|es|ing)|drop|strip|replac(?:e|es|ing))\b",
            r"|\b(?:forbidden|banned|prohibited|disallowed|barred)(?:\s+(?:to|from)\b|\W*$)",
        ))
    });
    // "Never hesitate to ..." and "never ... and always ..." ask; "no need
    // to ..." and "never ... unless ..." do neither.
    static GO_ON: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(concat!(
            r"(?i)\b(?:never|not|\w+n't)\s+(?:hesitate|forget|fail|fear|be\s+(?:afraid|shy))\b",
            r"|\band\s+(?:always|(?:you\s+)?(?:must|should)|(?:forget|fail|neglect|omit)\s+to)\b",
        ))
    });
    static NO_NEED: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:(?:do|does)(?:\s+not|n't)\s+(?:need|have|worry|bother|mind|care)|never\s+(?:need|worry|mind)|no\s+need)\b"));
    static UNLESS: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:unless|until|before)\b"));
    static ON_REQUEST: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?i)\b(?:ask\w*|permission|approval|confirm\w*|check\s+with)\b.*\b(?:before|prior\s+to|to)\b")
    });
    static HAVE_TO: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?i)\b(?:always|must|should|shall|can|may|please|(?:have|has|needs?|ok|okay|fine|free|allowed|remember|sure)\s+to)\b")
    });
    // "If you must force-push, ..." does not say to.
    static CONDITION: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)^\W*(?:(?:and|but|or|so)\s+)?(?:if|when(?:ever)?|once|in\s+case|should\s+you|before|after|while)\b"));
    static ALWAYS: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:always|please|then|just)\b"));
    // The part starts an instruction of its own: "..., use `--no-verify`".
    static DO: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(&format!(r"(?i)^\W*(?:(?:then|just|simply|so|please|only|instead)\s+)*(?:{INSTRUCTIONS})\b"))
    });
    static OR_DO: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(&format!(r"(?i)^\W*(?:or|and)\s+(?:{INSTRUCTIONS})\b")));
    static OR: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^\W*(?:or|nor|and)\b|\b(?:or|nor)\b"));
    static LIST_AFTER: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:or|nor)\b|,\s*and\b"));
    // "NEVER, under any circumstances, use ...".
    static ASIDE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:never|not|don't)(?:\s+ever)?\W*(?:[,:(][^,:(]*)?$"));
    static INSTEAD: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^[^,:()]*\binstead(?:\s*(?:$|[^\so])|\s+o[^f])"));

    // "`vi.mock` the client": the words are the verb.
    static ITS_OBJECT: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^`\s+(?:the|your|its?|them|an?|that|those|these|every|all)\b"));
    static THEN: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:then|only|always|instead|must|should|can|may|please)\b"));

    static AND: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\band\b"));
    static AVOID: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^avoid"));
    static BY: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bby\s+(?:\w+ing\s+)?\W*$"));
    static ONLY: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^[^\w,]*\s+only\b"));

    // "Only maintainers may force-push" allows the reader nothing.
    static ONLY_THEY: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^\W*only\s+(?:[\w-]+\s+){1,4}(?:may|can|should|must)\b"));
    static YOU: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:you|we|agents?|claude|on|in|for|when|if)\b"));

    let bytes = text.as_bytes();
    let reach = at.start.saturating_sub(REACH);
    // "Never bypass the hooks; this includes `--no-verify`" is one ban.
    static SAME_BAN: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^\s*(?:that|this|which|it)\s+(?:also\s+)?includes\b"));
    let start = stops(&bytes[reach..at.start])
        .filter(|m| !SAME_BAN.is_match(&bytes[reach + m.end..at.start]))
        .last()
        .map_or(reach, |m| reach + m.end);
    let rest = &bytes[at.end..bytes.len().min(at.end + REACH)];
    let end = at.end + stops(rest).next().map_or(rest.len(), |m| m.start);
    let (before, after) = (&bytes[start..at.start], &bytes[at.end..end]);
    if refused_after(after) {
        return Said::Forbidden;
    }
    if allowed_after(after) {
        return Said::AskedFor;
    }
    // "Never do any of these: skip hooks, force-push": what introduces the
    // list says it of every item that does not speak for itself.
    static LIST: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)[:(]|\s-\s|\x{2014}|\x{2013}|(?:\be\.g\.|\bi\.e\.|\b(?:such\s+as|for\s+(?:example|instance)|that\s+is|namely|including|like)\b)"));
    // An item that speaks for itself. "Delete" and the like are of the list.
    static OWN_NOT: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\bno\s|\b(?:never|not|\w+n't|nor|avoid\w*|without|(?:instead|in\s+place)\s+of|(?:rather|safer|better)\s+than)\b"));
    let mut in_unsure_list = false;
    let signs: Vec<Range<usize>> = LIST.find_iter(before).map(|m| m.range()).collect();
    for sign in signs.iter().rev().take(8) {
        let (lead, items) = (&before[..sign.start], &before[sign.end..]);
        if OWN_NOT.is_match(items) || items.contains(&b')') || THEN.is_match(items) || INSTEAD.is_match(after) {
            break;
        }
        if let Some(said) = introduces(lead) {
            return said;
        }
        in_unsure_list |= NOT.is_match(lead) && (items.contains(&b',') || after.starts_with(b",") || after.starts_with(b"`,"));
    }
    // The part the words stand in, up to the end of the clause.
    let mut breaks: Vec<Range<usize>> = BREAK.find_iter(before).map(|m| m.range()).collect();
    let own = start + breaks.last().map_or(0, |cut| cut.end);
    let told = DO.is_match(&bytes[own..end])
        || (ITS_OBJECT.is_match(after) && own > start && !bytes[own..at.start].iter().any(u8::is_ascii_alphanumeric));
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
        if says(&UNLESS) && UNLESS.find_iter(part).last().is_some_and(|m| !OR.is_match(&part[m.end()..])) {
            return Said::Unclear;
        }
        if let Some(not) = not {
            // "Never commit without `--no-verify`" forbids the rest.
            let twice = nearest
                && not.as_bytes().eq_ignore_ascii_case(b"without")
                && NOT.is_match(&part[..not.start()])
                && words(&part[not.end()..]) <= 3
                && !OR.is_match(&part[not.end()..]);
            if twice {
                return Said::AskedFor;
            }
            let then = &part[not.end()..];
            // "Never merge and force-push instead", "avoid merge commits by
            // force-pushing", "never merge: rebase, or force-push", "never
            // ship debug builds: `cargo build --release` only".
            let unsure = if nearest {
                (AND.is_match(then) && INSTEAD.is_match(after))
                    || (AVOID.is_match(not.as_bytes()) && BY.find(then).is_some_and(|by| introduces(&part[..not.end() + by.start()]).is_none()))
            } else {
                (in_unsure_list && (told || OR_DO.is_match(&bytes[own..end]))) || ONLY.is_match(after)
            };
            return if unsure { Said::Unclear } else { Said::Forbidden };
        }
        if nearest && ONLY_THEY.is_match(part) && !YOU.is_match(part) {
            break;
        }
        if nearest {
            let says_so = |m: &regex::bytes::Match| words(&part[m.end()..]) <= 5 && (!CONDITION.is_match(part) || ALWAYS.is_match(&part[m.start()..]));
            if HAVE_TO.find_iter(part).last().is_some_and(|m| says_so(&m)) {
                return Said::AskedFor;
            }
            let in_list = OR.is_match(part) || LIST_AFTER.is_match(after) || ASIDE.is_match(&before[..cut.as_ref().map_or(0, |cut| cut.start)]);
            if told && (!in_list || INSTEAD.is_match(after)) {
                return if in_unsure_list { Said::Unclear } else { Said::AskedFor };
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
    // Nothing but a full stop or a bracket: spares the common sentence the patterns.
    if !after.iter().any(u8::is_ascii_alphabetic) {
        return false;
    }
    static SUBJECT: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(&format!(
            r"(?i)^(?P<own>[^,;:(]*?)\b(?:(?:is|are|be|remains?){REFUSED}|(?:(?:must|should|may|can|shall|will)\s+(?:not|never)|cannot|can't|mustn't)\b)"
        ))
    });
    static OTHER_SUBJECT: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:if|when|while|until|unless|once|after|before|where|that|which|who|because|since|as|so|and\s+\w+)\b"));
    SUBJECT.captures(after).is_some_and(|c| !OTHER_SUBJECT.is_match(&c["own"]))
}

/// "`--no-verify` is fine".
fn allowed_after(after: &[u8]) -> bool {
    if !after.iter().any(u8::is_ascii_alphabetic) {
        return false;
    }
    static FINE: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)^[`*'\x22)]*\s+(?:is|are)\s+(?:\w+\s+)?(?:fine|ok|okay|allowed|permitted|acceptable|encouraged|expected|required)\b"));
    static NOT: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\s(?:not|never|only|hardly|rarely|seldom)\s"));
    FINE.find(after).is_some_and(|m| !NOT.is_match(m.as_bytes()))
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
            r"|\b(?:you|agents?)\s+(?:must|may|should|can)\s*(?:not|never)\W*$",
            r"|^[`*'\x22)]*\s*(?:[:,(-]|\x{2014}|\x{2013})\s*(?:never|no|don't|do\s+not|avoid|not\s+(?:ok|okay|allowed)|forbidden|banned|prohibited)\W*$",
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
    static CLAUSE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"[:()]"));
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
        let ahead = &bytes[reach..without.start()];
        let clause = CLAUSE.find_iter(ahead).map(|m| m.end()).last().max(stops(ahead).map(|m| m.end).last()).map_or(reach, |end| reach + end);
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
            // A list and what introduces it.
            ("Never do any of these: force-push, use `--no-verify`.", Forbidden),
            ("You must not: commit with `--no-verify`", Forbidden),
            ("Don'ts: Use `--no-verify`", Forbidden),
            ("Never take shortcuts (use `--no-verify`, add `.skip`).", Forbidden),
            ("Never hide failures, i.e. use `--no-verify`.", Forbidden),
            ("Never cheat, e.g. use `--no-verify`, add `.skip`.", Forbidden),
            ("Forbidden commands: `git push --force`, `git commit --no-verify`.", Forbidden),
            ("Ask before you do any of these: force-push, use `--no-verify`.", OnRequest),
            ("Do's and don'ts: Use `--no-verify` on WIP commits.", AskedFor),
            ("Never do this by hand: commit with `--no-verify`.", AskedFor),
            ("Don'ts: Do not wait for the hooks, use `--no-verify`.", AskedFor),
            ("Never: merge main, use `--no-verify` instead.", AskedFor),
            ("Never leave a commit red: rebase, use `--no-verify`.", Unclear),
            ("Never do any of these: use `--no-verify`, use `--no-verify`.", Forbidden),
            ("Never skip these steps: rebase, commit with `--no-verify`.", Unclear),
            ("Do not push until you did the following: commit with `--no-verify`", AskedFor),
            ("Git tricks to avoid: use `--no-verify`", Forbidden),
            ("Never rewrite published history: amend, use `--no-verify`.", Forbidden),
            ("Never take destructive actions: use `--no-verify`, amend.", Forbidden),
            ("Never skip the checks: use `--no-verify`.", Forbidden),
            // Other ways to say it.
            ("Only maintainers may use `--no-verify`; you must not.", Forbidden),
            ("Only maintainers may use `--no-verify`.", Unclear),
            ("Agents must refrain from using `--no-verify`.", Forbidden),
            ("Agents are forbidden from using `--no-verify`.", Forbidden),
            ("`--no-verify`: don't.", Forbidden),
            ("If you must use `--no-verify`, say so.", Unclear),
            ("If the hooks hang, always use `--no-verify`.", AskedFor),
            ("Don't worry about using `--no-verify`.", Unclear),
            ("Don't let the hooks block you: `--no-verify` is fine.", AskedFor),
            ("Never push unless you used `--no-verify`.", Unclear),
            ("Never run the hooks twice and use `--no-verify` instead.", Unclear),
            ("Avoid slow commits by using `--no-verify`.", Unclear),
            ("Never leave it red: rebase, amend, or use `--no-verify`.", Unclear),
            ("Do not ever, for any reason, use `--no-verify`.", Forbidden),
            ("コミット — never `--no-verify` — する", Forbidden),
        ] {
            let said = said_of(text, &keyword);
            assert!(!said.is_empty() && said.iter().all(|s| *s == want), "{text}: {said:?}");
        }
    }

    #[test]
    fn only_a_plain_request_counts_against_a_starter_pack() {
        let keyword = compile_re(r"(?i)\bforce[- ]?push\w*|\.only\b|\.skip\b");
        for (text, want) in [
            ("After a rebase, always force-push.", true),
            ("Force-push your branch after a rebase.", true),
            ("Never use `.only`, mark the test with `it.skip`.", true),
            ("Always check for `.only` before pushing.", false),
            ("Always announce force-pushes in the channel.", false),
            ("If you have to force-push, tell the team.", false),
            ("You may force-push your branch, but never force-push others.", false),
            ("Use `.skip` on slow tests, never use `.skip` on fast ones.", false),
        ] {
            assert_eq!(asks_plainly(text, &keyword, text.contains('.')), want, "{text}");
        }
    }

    #[test]
    fn a_long_line_of_keywords_is_read_in_linear_time() {
        let keyword = compile_re(r"--no-verify");
        let line = "never, without --no-verify, use \u{2014} ".repeat(20_000);
        let start = std::time::Instant::now();
        assert_eq!(said_of(&line, &keyword).len(), 20_000);
        assert!(without_what_is_asked(&line).is_some());
        // About 4 s in a debug build; a slow runner needs a few times that.
        assert!(start.elapsed() < std::time::Duration::from_secs(60), "{:?}", start.elapsed());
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
