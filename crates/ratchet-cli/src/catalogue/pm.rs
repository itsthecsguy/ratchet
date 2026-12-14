//! Package-manager matching helpers and rule tables for the catalogue.

use std::sync::LazyLock;

use ratchet_syntax::ja;
use regex::bytes::Regex as BytesRegex;

use super::{compile_re, contains_ascii_ci};

pub(super) type ManagerRules = (Vec<&'static str>, Vec<(&'static str, &'static str)>);

pub(super) fn pm_banned_re(pm: &str) -> Option<&'static BytesRegex> {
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

/// Subcommands that talk to the registry or the account, not to the
/// project's dependencies: "do not run `npm publish`" says nothing about
/// which package manager the repository uses.
const REGISTRY_SUBCOMMANDS: &[&str] = &[
    "publish", "unpublish", "version", "login", "logout", "adduser", "whoami", "pack", "deprecate", "owner", "token",
    "dist-tag", "access", "audit", "view", "info", "search", "config", "cache", "link", "unlink",
];

/// True when `text` names one of the managers `banned_re` matches as a
/// program in its own right: at least one mention is not followed by a
/// registry or account subcommand, and is not a part of a file's name
/// (`pnpm-lock.yaml`, `yarn.lock`, `node_modules/.pnpm`).
pub(super) fn names_manager_itself(text: &str, banned_re: &BytesRegex) -> bool {
    manager_mentions(text, banned_re).next().is_some()
}

/// Where `text` names a manager `banned_re` matches as a program (see
/// [`names_manager_itself`]): byte ranges.
fn manager_mentions<'t>(text: &'t str, banned_re: &'t BytesRegex) -> impl Iterator<Item = (usize, usize)> + 't {
    let bytes = text.as_bytes();
    banned_re.find_iter(bytes).filter(move |m| {
        let joined_after = matches!(bytes.get(m.end()), Some(b'-' | b'.' | b'/' | b'_'))
            && bytes.get(m.end() + 1).is_some_and(u8::is_ascii_alphanumeric);
        let joined_before = m.start() > 0 && matches!(bytes[m.start() - 1], b'-' | b'.' | b'/' | b'_' | b'@');
        if joined_after || joined_before {
            return false;
        }
        let next: String = text[m.end()..]
            .trim_start_matches([' ', '\t'])
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        !REGISTRY_SUBCOMMANDS.contains(&next.to_ascii_lowercase().as_str())
    })
    .map(|m| (m.start(), m.end()))
}

/// Does an English negation govern a manager `banned_re` matches, in the
/// same clause: before it ("Never use npm", "no `npm install`", "use pnpm,
/// never yarn") or after it ("npm must not be used")? Not "Use `npx tsc`
/// to typecheck; never commit type errors" or "Run `npm run check` - must
/// exit 0 with no errors", where it governs something else.
pub(super) fn manager_negated(text: &str, banned_re: &BytesRegex) -> bool {
    static BEFORE: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|no|avoid|not)\b"));
    static AFTER: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?i)^[^;]*?\b(?:must\s+not|mustn't|should\s+not|shouldn't|is\s+not|isn't|are\s+not|aren't|may\s+not|cannot|can't|never|forbidden|banned|prohibited|not\s+allowed|disallowed)\b")
    });
    let boundary = |c: char| matches!(c, ';' | ',' | '(' | ')' | '\u{2014}' | '\u{2013}');
    manager_mentions(text, banned_re).any(|(start, end)| {
        let before = &text[..start];
        let clause_before = &before[before.rfind(boundary).map_or(0, |at| at + 1)..];
        let after = &text[end..];
        let clause_after = &after[..after.find(boundary).unwrap_or(after.len())];
        BEFORE.is_match(clause_before.as_bytes()) || AFTER.is_match(clause_after.as_bytes())
    })
}

pub(super) fn pm_own_re(pm: &str) -> Option<&'static BytesRegex> {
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
pub(super) fn pm_negated_in_sentence(text: &str, pm: &str) -> bool {
    if !contains_ascii_ci(text, pm.as_bytes()) {
        return false;
    }
    let bytes = text.as_bytes();
    if pm_neg_own_re(pm).is_some_and(|r| r.is_match(bytes)) {
        return true;
    }
    static NEG_LIST: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|avoid)\s+(?:ever\s+)?(?:run|use|call|invoke|execute|start)\s+`[^`]+`(?:\s*,\s*(?:or\s+|and\s+)?|\s+(?:or|and)\s+)`([^`]+)`")
    });
    let Some(own_re) = pm_own_re(pm) else { return false };
    if NEG_LIST
        .captures_iter(bytes)
        .filter_map(|c| c.get(1))
        .any(|m| own_re.is_match(m.as_bytes()))
    {
        return true;
    }
    // 「pnpm は使わない」「pnpm も npm も使わない」「npm ではなく pnpm」「npm 以外」:
    // a prohibition or exclusion after `pm` in the same clause, not crossing
    // another predicate (「pnpm を使い、npm は使わない」 does not forbid pnpm,
    // and 「pnpm 以外は禁止」 does not forbid pnpm).
    static JA_EXCL: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"^(?:`|\s|コマンド|など|等)*(?:ではなく|じゃなく|の代わりに)")
    });
    static JA_IGAI: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"^(?:`|\s|コマンド|など|等)*以外")
    });
    const CROSSES_PRED: &[&str] = &[
        "使う", "使い", "使用す", "使用し", "利用す", "利用し", "採用", "統一", "ではなく", "じゃなく", "代わり",
        "場合", "とき", "時は", "なら",
    ];
    let prohibitions = ja::prohibitions(text, true);
    let has_prohib_after = |from: usize| {
        prohibitions.iter().any(|&at| {
            at >= from
                && ja::same_clause(text, from, at)
                && !CROSSES_PRED.iter().any(|w| text[from..at].contains(w))
        })
    };
    own_re.find_iter(bytes).any(|m| {
        let after = &text[m.end()..];
        let after_span = if text[..m.start()].matches('`').count() % 2 == 1 {
            after.split_once('`').map(|(_, r)| r).unwrap_or(after)
        } else {
            after
        };
        if JA_EXCL.is_match(after_span.as_bytes()) {
            return true;
        }
        if JA_IGAI.is_match(after_span.as_bytes()) {
            return !has_prohib_after(m.end());
        }
        has_prohib_after(m.end())
    })
}

pub(super) fn is_pm_policy_sentence(text: &str, pm: &str) -> bool {
    if !contains_ascii_ci(text, pm.as_bytes()) {
        return false;
    }
    if ja::is_non_instruction(text) {
        return false;
    }
    static PM_MGR: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i:\bpackage\s+managers?\b)|パッケージマネージャ"));
    // 「pnpm を使う」「pnpm を使用」「pnpm だけを使う」「pnpm で統一する」「pnpm のみ使用可」.
    static JA_POLICY: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"\b((?i:pnpm|yarn|bun|npm|uv|poetry))\b(?:\s+(?i:add|remove|install|sync|lock))?[`*_]*\s*(?:(?:(?:だけ|のみ)\s*(?:を|で)?|を|で)\s*(?:(?:常に|必ず|いつも)\s*)?(?:(?:使わ|使用し|利用し)(?:なければ|なくては|ないと)(?:ならない|なりません|いけない|いけません|だめ|ダメ)|使う|使います|使用する|使用します|使用して|使用し|使用(?:\s*(?:。|、)|$)|利用する|利用します|利用して|利用し|利用(?:\s*(?:。|、)|$)|採用(?:する|します|して|し|(?:\s*(?:。|、)|$))|使って|(?:使い|使え)(?:\s*(?:。|、)|$))|(?:に|で)\s*(?:統一|限定|管理)(?:する|します|して|し)?|(?:だけ|のみ)(?:\s*(?:使用可|利用可|許可))?(?:\s*(?:。|、)|$)|一択(?:\s*(?:。|、)|$))")
    });
    // 「npm ではなく pnpm」 (a contrast without a trailing verb).
    static JA_AFTER_EXCL: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?:ではなく|じゃなく|ではなくて|の代わりに|じゃなくて)(?:、|,|\s|`|\*|_)*$")
    });
    // 「pnpm 以外は使用禁止」「pnpm 以外は使わない」.
    static JA_IGAI: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"^(?:`|\s|コマンド|など|等)*以外")
    });
    let Some(own_re) = pm_own_re(pm) else { return false };
    if pm_negated_in_sentence(text, pm) {
        return false;
    }
    let bytes = text.as_bytes();
    if pm_policy_re(pm).is_some_and(|r| r.is_match(bytes)) {
        return true;
    }
    // Not 「pnpm を使用しない理由」「pnpm を使う場合は」: the verb matched is
    // negated or conditional.
    let policy = |c: &regex::bytes::Captures| {
        let Some(full) = c.get(0) else { return false };
        let rest = &text[full.end()..];
        c.get(1).is_some_and(|m| m.as_bytes().eq_ignore_ascii_case(pm.as_bytes()))
            && !["ない", "なく", "ません", "ず", "場合", "とき", "時", "なら"].iter().any(|n| rest.starts_with(n))
    };
    if JA_POLICY.captures_iter(bytes).any(|c| policy(&c)) {
        return true;
    }
    if ja::is_japanese(text)
        && own_re.find_iter(bytes).any(|m| {
            !ja::has_preceding_conditional(&text[..m.start()])
                && JA_AFTER_EXCL.is_match(&bytes[..m.start()])
                && text[m.end()..].trim_start_matches(['`', '*', '_', ' ']).trim_end_matches(['。', '．', '.', '！', '!']).is_empty()
        })
    {
        return true;
    }
    if ja::is_japanese(text) {
        let prohibitions = ja::prohibitions(text, true);
        if own_re.find_iter(bytes).any(|m| {
            let after = &text[m.end()..];
            let after_span = if text[..m.start()].matches('`').count() % 2 == 1 {
                after.split_once('`').map(|(_, r)| r).unwrap_or(after)
            } else {
                after
            };
            !ja::has_preceding_conditional(&text[..m.start()])
                && JA_IGAI.is_match(after_span.as_bytes())
                && prohibitions.iter().any(|&at| at >= m.end() && ja::same_clause(text, m.end(), at))
        }) {
            return true;
        }
    }
    PM_MGR.is_match(bytes)
        && own_re.is_match(bytes)
        && (!ja::is_japanese(text) || !ja::has_preceding_conditional(text))
}

/// Package managers this catalogue knows: (banned programs, suggestions).
pub(super) fn manager_table(pm: &str) -> Option<ManagerRules> {
    Some(match pm {
        "pnpm" => (
            vec!["npm", "npx", "yarn"],
            vec![
                ("npm", "pnpm {{args}}"),
                // `pnpm ci` does not exist.
                ("npm ci", "pnpm install --frozen-lockfile"),
                // `npx tsc` runs the project's own binary, as `pnpm exec` does;
                // `pnpm dlx` fetches a package of that name from the registry.
                ("npx", "pnpm exec {{args}}"),
                ("yarn", "pnpm {{args}}"),
                ("*", "pnpm {{args}}"),
            ],
        ),
        "yarn" => (
            vec!["npm", "npx", "pnpm"],
            vec![
                ("npm", "yarn {{args}}"),
                ("npm ci", "yarn install --immutable"),
                // `yarn run` runs a dependency's binary in Yarn 1 and later;
                // `yarn dlx` fetches from the registry and is Yarn 2+ only.
                ("npx", "yarn run {{args}}"),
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
