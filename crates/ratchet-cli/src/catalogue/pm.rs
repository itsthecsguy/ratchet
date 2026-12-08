//! Package-manager matching helpers and rule tables for the catalogue.

use std::sync::LazyLock;

use ratchet_syntax::ja;
use regex::bytes::Regex as BytesRegex;
use regex::Regex as UnicodeRegex;

use super::{compile_re, contains_ascii_ci};

pub(super) type ManagerRules = (Vec<&'static str>, Vec<(&'static str, &'static str)>);

pub(super) fn ja_pm_prohibition_re() -> &'static UnicodeRegex {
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
pub(super) fn ja_pm_negated_in_sentence(text: &str, pm: &str) -> bool {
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
                && ja::prohibits_following(&clause[pm_match.end()..], pm_match.as_str().ends_with('ず'))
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
    if !ja::is_japanese(text) || ja::is_disqualified(text) || !contains_ascii_ci(text, pm.as_bytes()) {
        return false;
    }
    if ja_pm_negated_in_sentence(text, pm) {
        return false;
    }
    let Some(own_re) = pm_own_re(pm) else { return false };
    if text.contains("パッケージマネージャ")
        && !ja::has_preceding_conditional(text)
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
            if ja::positive_follows_ok(&after_token[pm_pred.end()..]) {
                return true;
            }
        }
        if AFTER_DEWANAKU.is_match(before) && ja::positive_follows_ok(after_token) {
            return true;
        }
    }
    false
}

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
/// registry or account subcommand.
pub(super) fn names_manager_itself(text: &str, banned_re: &BytesRegex) -> bool {
    banned_re.find_iter(text.as_bytes()).any(|m| {
        let next: String = text[m.end()..]
            .trim_start_matches([' ', '\t'])
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        !REGISTRY_SUBCOMMANDS.contains(&next.to_ascii_lowercase().as_str())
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

pub(super) fn is_pm_policy_sentence(text: &str, pm: &str) -> bool {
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

/// Package managers this catalogue knows: (banned programs, suggestions).
pub(super) fn manager_table(pm: &str) -> Option<ManagerRules> {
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
