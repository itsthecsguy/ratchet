//! Zero-dependency path glob compiler and matcher with `literal_separator(true)` semantics.
//!
//! Supports `*`, `**`, `?`, `[...]`, `[!...]`, `[^...]`, POSIX classes (`[[:digit:]]`),
//! nested `{a,b}` alternates, and backslash escaping.
//!
//! Common patterns (`foo.ts`, `.env*`, `*.ts`, `**/foo.ts`, `**/.env*`, `**/*.ts`,
//! `services/**`, `**`) take a zero-allocation fast path. General patterns compile to
//! a linear-time Thompson NFA so pathological globs cannot trigger exponential
//! backtracking or exponential brace expansion. Matching one allocates only when the
//! pattern is very long.

use std::borrow::Cow;
use std::fmt;

/// Maximum nesting depth for `{...}` alternate groups.
const MAX_ALTERNATES_DEPTH: usize = 64;

/// Error returned when a glob pattern has invalid syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobError {
    message: String,
}

impl GlobError {
    fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl fmt::Display for GlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for GlobError {}

/// A compiled glob pattern with `literal_separator(true)` semantics.
///
/// `*`, `?`, and `[...]` never match `/` (or `\` on Windows-style paths when the
/// pattern does not explicitly escape a literal backslash). `**` matches across
/// path separators when occupying a full path segment (`**`, `**/...`, `/**`, `/**/`).
#[derive(Debug, Clone)]
pub struct FastGlob {
    kind: GlobKind,
}

#[derive(Debug, Clone)]
enum GlobKind {
    MatchAll,
    Exact(String),
    Prefix(String),
    Suffix(String),
    AnyDirExact(String),
    AnyDirPrefix(String),
    AnyDirSuffix(String),
    DirPrefixAny(String),
    Nfa(GlobNfa),
}

/// Borrowed fast-path classification for zero-allocation one-shot matching.
enum BorrowedFast<'a> {
    MatchAll,
    Exact(&'a str),
    Prefix(&'a str),
    Suffix(&'a str),
    AnyDirExact(&'a str),
    AnyDirPrefix(&'a str),
    AnyDirSuffix(&'a str),
    DirPrefixAny(&'a str),
}

impl<'a> BorrowedFast<'a> {
    fn parse(pattern: &'a str) -> Option<Self> {
        if pattern.contains(['\\', '?', '[', ']', '{', '}']) {
            return None;
        }
        if pattern == "**" {
            return Some(Self::MatchAll);
        }
        if !pattern.contains('*') {
            return Some(Self::Exact(pattern));
        }
        if !pattern.contains('/') {
            if let Some(prefix) = pattern.strip_suffix('*') {
                if !prefix.is_empty() && !prefix.contains('*') {
                    return Some(Self::Prefix(prefix));
                }
            }
            if let Some(suffix) = pattern.strip_prefix('*') {
                if !suffix.is_empty() && !suffix.contains('*') {
                    return Some(Self::Suffix(suffix));
                }
            }
            return None;
        }
        if let Some(prefix) = pattern.strip_suffix("/**") {
            if !prefix.is_empty() && !prefix.contains('*') {
                return Some(Self::DirPrefixAny(prefix));
            }
        }
        let rest = pattern.strip_prefix("**/")?;
        if rest.is_empty() || rest.contains('/') {
            return None;
        }
        if !rest.contains('*') {
            return Some(Self::AnyDirExact(rest));
        }
        if let Some(prefix) = rest.strip_suffix('*') {
            if !prefix.is_empty() && !prefix.contains('*') {
                return Some(Self::AnyDirPrefix(prefix));
            }
        }
        if let Some(suffix) = rest.strip_prefix('*') {
            if !suffix.is_empty() && !suffix.contains('*') {
                return Some(Self::AnyDirSuffix(suffix));
            }
        }
        None
    }

    fn into_owned(self) -> GlobKind {
        match self {
            Self::MatchAll => GlobKind::MatchAll,
            Self::Exact(s) => GlobKind::Exact(s.to_owned()),
            Self::Prefix(s) => GlobKind::Prefix(s.to_owned()),
            Self::Suffix(s) => GlobKind::Suffix(s.to_owned()),
            Self::AnyDirExact(s) => GlobKind::AnyDirExact(s.to_owned()),
            Self::AnyDirPrefix(s) => GlobKind::AnyDirPrefix(s.to_owned()),
            Self::AnyDirSuffix(s) => GlobKind::AnyDirSuffix(s.to_owned()),
            Self::DirPrefixAny(s) => GlobKind::DirPrefixAny(s.to_owned()),
        }
    }

    fn is_match(&self, path: &str) -> bool {
        let norm: Cow<'_, str> = if path.contains('\\') {
            Cow::Owned(path.replace('\\', "/"))
        } else {
            Cow::Borrowed(path)
        };
        let p = norm.as_ref();
        match self {
            Self::MatchAll => true,
            Self::Exact(exact) => p == *exact,
            Self::Prefix(prefix) => p.strip_prefix(prefix).is_some_and(|rest| !rest.contains('/')),
            Self::Suffix(suffix) => p.strip_suffix(suffix).is_some_and(|rest| !rest.contains('/')),
            Self::AnyDirExact(name) => p.rsplit('/').next().is_some_and(|b| !b.is_empty() && b == *name),
            Self::AnyDirPrefix(prefix) => p.rsplit('/').next().is_some_and(|b| b.starts_with(prefix)),
            Self::AnyDirSuffix(suffix) => p.rsplit('/').next().is_some_and(|b| b.ends_with(suffix)),
            Self::DirPrefixAny(prefix) => {
                p.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
            }
        }
    }
}

impl FastGlob {
    /// Parses and compiles `pattern` with `literal_separator(true)`.
    pub fn new(pattern: &str) -> Result<Self, GlobError> {
        if let Some(fast) = BorrowedFast::parse(pattern) {
            return Ok(Self { kind: fast.into_owned() });
        }
        let tokens = parse_tokens(pattern)?;
        let nfa = GlobNfa::compile(&tokens);
        Ok(Self { kind: GlobKind::Nfa(nfa) })
    }

    /// Validates `pattern` without retaining the compiled matcher.
    pub fn validate(pattern: &str) -> Result<(), GlobError> {
        if BorrowedFast::parse(pattern).is_some() {
            return Ok(());
        }
        parse_tokens(pattern).map(|_| ())
    }

    /// Returns `true` when `path` matches this glob.
    pub fn is_match(&self, path: &str) -> bool {
        match &self.kind {
            GlobKind::MatchAll => true,
            GlobKind::Exact(s) => BorrowedFast::Exact(s).is_match(path),
            GlobKind::Prefix(s) => BorrowedFast::Prefix(s).is_match(path),
            GlobKind::Suffix(s) => BorrowedFast::Suffix(s).is_match(path),
            GlobKind::AnyDirExact(s) => BorrowedFast::AnyDirExact(s).is_match(path),
            GlobKind::AnyDirPrefix(s) => BorrowedFast::AnyDirPrefix(s).is_match(path),
            GlobKind::AnyDirSuffix(s) => BorrowedFast::AnyDirSuffix(s).is_match(path),
            GlobKind::DirPrefixAny(s) => BorrowedFast::DirPrefixAny(s).is_match(path),
            GlobKind::Nfa(nfa) => nfa.is_match(path),
        }
    }

    /// One-shot match that avoids allocating for common globs. Invalid patterns
    /// return `false`.
    pub fn matches_pattern(pattern: &str, path: &str) -> bool {
        if let Some(fast) = BorrowedFast::parse(pattern) {
            return fast.is_match(path);
        }
        Self::new(pattern).is_ok_and(|g| g.is_match(path))
    }
}

/// A compiled collection of [`FastGlob`] patterns.
#[derive(Debug, Clone, Default)]
pub struct GlobSet {
    globs: Vec<FastGlob>,
}

impl GlobSet {
    /// Empty set (matches nothing).
    pub fn empty() -> Self {
        Self { globs: Vec::new() }
    }

    /// Wraps a pre-built vector of [`FastGlob`]s.
    pub fn from_globs(globs: Vec<FastGlob>) -> Self {
        Self { globs }
    }

    /// Compiles every pattern in `patterns`; returns `Err` on the first invalid glob.
    pub fn compile_strict(patterns: &[String]) -> Result<Self, GlobError> {
        let mut globs = Vec::with_capacity(patterns.len());
        for raw in patterns {
            globs.push(FastGlob::new(raw)?);
        }
        Ok(Self { globs })
    }

    /// Compiles every valid pattern in `patterns`, dropping invalid ones (which
    /// therefore match nothing).
    pub fn compile_lossy(patterns: &[String]) -> Self {
        let mut globs = Vec::with_capacity(patterns.len());
        for raw in patterns {
            if let Ok(g) = FastGlob::new(raw) {
                globs.push(g);
            }
        }
        Self { globs }
    }

    /// True when the set has no compiled globs.
    pub fn is_empty(&self) -> bool {
        self.globs.is_empty()
    }

    /// True when any glob in the set matches `path`.
    pub fn is_match(&self, path: &str) -> bool {
        self.globs.iter().any(|g| g.is_match(path))
    }
}

/// Strips leading `./` or `.\` prefixes from a relative path.
pub(crate) fn strip_dot_slash(mut path: &str) -> &str {
    loop {
        if let Some(rest) = path.strip_prefix("./").or_else(|| path.strip_prefix(".\\")) {
            path = rest;
        } else {
            return path;
        }
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Literal(char),
    Any,
    ZeroOrMore,
    RecursivePrefix,
    RecursiveSuffix,
    RecursiveZeroOrMore,
    Class { negated: bool, ranges: Vec<(char, char)> },
    Alternates(Vec<Vec<Token>>),
}

struct Parser<'a> {
    alternates_stack: Vec<usize>,
    branches: Vec<Vec<Token>>,
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    prev: Option<char>,
    cur: Option<char>,
}

fn parse_tokens(pattern: &str) -> Result<Vec<Token>, GlobError> {
    let mut p = Parser {
        alternates_stack: Vec::new(),
        branches: vec![Vec::with_capacity(pattern.len())],
        chars: pattern.chars().peekable(),
        prev: None,
        cur: None,
    };
    p.parse()?;
    if p.branches.len() > 1 {
        return Err(GlobError::new("unclosed alternate group; missing '}'"));
    }
    Ok(p.branches.pop().unwrap_or_default())
}

impl<'a> Parser<'a> {
    fn parse(&mut self) -> Result<(), GlobError> {
        while let Some(c) = self.bump() {
            match c {
                '?' => self.push_token(Token::Any)?,
                '*' => self.parse_star()?,
                '[' => self.parse_class()?,
                '{' => self.push_alternate()?,
                '}' => self.pop_alternate()?,
                ',' => self.parse_comma()?,
                '\\' => self.parse_backslash()?,
                c => self.push_token(Token::Literal(c))?,
            }
        }
        Ok(())
    }

    fn bump(&mut self) -> Option<char> {
        self.prev = self.cur;
        self.cur = self.chars.next();
        self.cur
    }

    fn peek(&mut self) -> Option<char> {
        self.chars.peek().copied()
    }

    fn push_token(&mut self, tok: Token) -> Result<(), GlobError> {
        let Some(pat) = self.branches.last_mut() else {
            return Err(GlobError::new("unopened alternate group; missing '{'"));
        };
        pat.push(tok);
        Ok(())
    }

    fn pop_token(&mut self) -> Result<Option<Token>, GlobError> {
        let Some(pat) = self.branches.last_mut() else {
            return Err(GlobError::new("unopened alternate group; missing '{'"));
        };
        Ok(pat.pop())
    }

    fn have_tokens(&self) -> Result<bool, GlobError> {
        let Some(pat) = self.branches.last() else {
            return Err(GlobError::new("unopened alternate group; missing '{'"));
        };
        Ok(!pat.is_empty())
    }

    fn push_alternate(&mut self) -> Result<(), GlobError> {
        if self.alternates_stack.len() >= MAX_ALTERNATES_DEPTH {
            return Err(GlobError::new("too many nested alternate groups"));
        }
        self.alternates_stack.push(self.branches.len());
        self.branches.push(Vec::new());
        Ok(())
    }

    fn pop_alternate(&mut self) -> Result<(), GlobError> {
        let Some(start) = self.alternates_stack.pop() else {
            return Err(GlobError::new("unopened alternate group; missing '{'"));
        };
        let alts = Token::Alternates(self.branches.drain(start..).collect());
        self.push_token(alts)
    }

    fn parse_comma(&mut self) -> Result<(), GlobError> {
        if self.alternates_stack.is_empty() {
            self.push_token(Token::Literal(','))
        } else {
            self.branches.push(Vec::new());
            Ok(())
        }
    }

    fn parse_backslash(&mut self) -> Result<(), GlobError> {
        match self.bump() {
            None => Err(GlobError::new("dangling escape")),
            Some(c) => self.push_token(Token::Literal(c)),
        }
    }

    fn parse_star(&mut self) -> Result<(), GlobError> {
        let prev = self.prev;
        if self.peek() != Some('*') {
            return self.push_token(Token::ZeroOrMore);
        }
        let _ = self.bump();
        if !self.have_tokens()? {
            if !self.peek().is_none_or(|c| c == '/') {
                self.push_token(Token::ZeroOrMore)?;
                self.push_token(Token::ZeroOrMore)?;
            } else {
                self.push_token(Token::RecursivePrefix)?;
                let _ = self.bump();
            }
            return Ok(());
        }
        if prev != Some('/') && (self.branches.len() <= 1 || (prev != Some(',') && prev != Some('{'))) {
            self.push_token(Token::ZeroOrMore)?;
            self.push_token(Token::ZeroOrMore)?;
            return Ok(());
        }
        let is_suffix = match self.peek() {
            None => {
                let _ = self.bump();
                true
            }
            Some(',' | '}') if self.branches.len() >= 2 => true,
            Some('/') => {
                let _ = self.bump();
                false
            }
            _ => {
                self.push_token(Token::ZeroOrMore)?;
                self.push_token(Token::ZeroOrMore)?;
                return Ok(());
            }
        };
        match self.pop_token()? {
            Some(Token::RecursivePrefix) => self.push_token(Token::RecursivePrefix)?,
            Some(Token::RecursiveSuffix) => self.push_token(Token::RecursiveSuffix)?,
            _ => {
                if is_suffix {
                    self.push_token(Token::RecursiveSuffix)?;
                } else {
                    self.push_token(Token::RecursiveZeroOrMore)?;
                }
            }
        }
        Ok(())
    }

    fn parse_class(&mut self) -> Result<(), GlobError> {
        fn finish_range(r: &mut (char, char), end: char) -> Result<(), GlobError> {
            r.1 = end;
            if r.1 < r.0 {
                Err(GlobError::new(format!("invalid character range '{}-{}'", r.0, r.1)))
            } else {
                Ok(())
            }
        }

        let mut ranges = Vec::new();
        let negated = match self.peek() {
            Some('!' | '^') => {
                let _ = self.bump();
                true
            }
            _ => false,
        };
        let mut first = true;
        let mut in_range = false;
        loop {
            let Some(c) = self.bump() else {
                return Err(GlobError::new("unclosed character class; missing ']'"));
            };
            match c {
                ']' => {
                    if first {
                        ranges.push((']', ']'));
                    } else {
                        break;
                    }
                }
                '-' => {
                    if first {
                        ranges.push(('-', '-'));
                    } else if in_range {
                        if let Some(last) = ranges.last_mut() {
                            finish_range(last, '-')?;
                        }
                        in_range = false;
                    } else {
                        in_range = true;
                    }
                }
                '[' if !in_range && self.peek() == Some(':') => {
                    if let Some(class_ranges) = self.try_parse_posix_class() {
                        ranges.extend_from_slice(class_ranges);
                        in_range = false;
                    } else {
                        ranges.push(('[', '['));
                        in_range = false;
                    }
                }
                c => {
                    if in_range {
                        if let Some(last) = ranges.last_mut() {
                            finish_range(last, c)?;
                        }
                    } else {
                        ranges.push((c, c));
                    }
                    in_range = false;
                }
            }
            first = false;
        }
        if in_range {
            ranges.push(('-', '-'));
        }
        self.push_token(Token::Class { negated, ranges })
    }

    fn try_parse_posix_class(&mut self) -> Option<&'static [(char, char)]> {
        let saved_chars = self.chars.clone();
        let saved_prev = self.prev;
        let saved_cur = self.cur;

        if self.bump() != Some(':') {
            self.chars = saved_chars;
            self.prev = saved_prev;
            self.cur = saved_cur;
            return None;
        }
        let mut name = String::new();
        loop {
            match self.bump() {
                Some(':') if self.peek() == Some(']') => {
                    let _ = self.bump();
                    let found = posix_class_ranges(&name);
                    if found.is_none() {
                        self.chars = saved_chars;
                        self.prev = saved_prev;
                        self.cur = saved_cur;
                    }
                    return found;
                }
                Some(c) if c.is_ascii_lowercase() && name.len() < 8 => name.push(c),
                _ => {
                    self.chars = saved_chars;
                    self.prev = saved_prev;
                    self.cur = saved_cur;
                    return None;
                }
            }
        }
    }
}

fn posix_class_ranges(name: &str) -> Option<&'static [(char, char)]> {
    Some(match name {
        "alnum" => &[('0', '9'), ('A', 'Z'), ('a', 'z')],
        "alpha" => &[('A', 'Z'), ('a', 'z')],
        "ascii" => &[('\x00', '\x7f')],
        "blank" => &[('\t', '\t'), (' ', ' ')],
        "cntrl" => &[('\x00', '\x1f'), ('\x7f', '\x7f')],
        "digit" => &[('0', '9')],
        "graph" => &[('!', '~')],
        "lower" => &[('a', 'z')],
        "print" => &[(' ', '~')],
        "punct" => &[('!', '/'), (':', '@'), ('[', '`'), ('{', '~')],
        "space" => &[('\t', '\r'), (' ', ' ')],
        "upper" => &[('A', 'Z')],
        "word" => &[('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')],
        "xdigit" => &[('0', '9'), ('A', 'F'), ('a', 'f')],
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Thompson NFA compiler & linear-time lockstep VM
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Op {
    Char(char),
    AnyNonSep,
    AnyChar,
    Class { negated: bool, ranges: Vec<(char, char)> },
    Split(usize, usize),
    Jump(usize),
    Match,
}

#[derive(Debug, Clone)]
struct GlobNfa {
    ops: Vec<Op>,
    /// True when the pattern explicitly contains a literal `\` (from `\\` or `[\]`),
    /// in which case candidate backslashes are matched literally instead of treated
    /// as Windows path separators.
    has_literal_backslash: bool,
    /// Text that every matching path contains (see [`needed_text`]). Most paths lack it
    /// and need no further look.
    needs: String,
}

/// Patterns of up to this many ops keep their states in one `u128`, a bit for each op.
const MAX_BIT_OPS: usize = u128::BITS as usize;

impl GlobNfa {
    fn compile(tokens: &[Token]) -> Self {
        let mut ops = Vec::with_capacity(tokens.len().saturating_mul(2) + 2);
        let mut has_literal_backslash = false;
        if tokens.len() == 1 && tokens[0] == Token::RecursivePrefix {
            // Standalone `**` (or `**/`) matches everything.
            let s = ops.len();
            ops.push(Op::Split(s + 1, s + 3));
            ops.push(Op::AnyChar);
            ops.push(Op::Jump(s));
        } else {
            emit_tokens(tokens, &mut ops, &mut has_literal_backslash);
        }
        ops.push(Op::Match);
        Self { ops, has_literal_backslash, needs: needed_text(tokens) }
    }

    fn is_match(&self, path: &str) -> bool {
        // A `\` in the path can stand for a `/` of the needed text, so such a path is
        // always matched in full.
        if !path.contains(self.needs.as_str()) && (self.has_literal_backslash || !path.contains('\\')) {
            return false;
        }
        if self.ops.len() <= MAX_BIT_OPS {
            self.is_match_bits(path)
        } else {
            self.is_match_lists(path)
        }
    }

    /// Whether the op at `pc` takes the character `c`.
    fn consumes(&self, pc: usize, c: char) -> bool {
        match &self.ops[pc] {
            Op::Char(expected) => c == *expected,
            Op::AnyNonSep => c != '/',
            Op::AnyChar => true,
            Op::Class { negated, ranges } => c != '/' && (ranges.iter().any(|&(a, b)| a <= c && c <= b) != *negated),
            Op::Split(..) | Op::Jump(..) | Op::Match => false,
        }
    }

    /// Without an allocation, for patterns of at most [`MAX_BIT_OPS`] ops.
    fn is_match_bits(&self, path: &str) -> bool {
        let mut cur = 0u128;
        add_epsilon_bits(&self.ops, 0, &mut cur);
        for raw_c in path.chars() {
            let c = if !self.has_literal_backslash && raw_c == '\\' { '/' } else { raw_c };
            let mut next = 0u128;
            while cur != 0 {
                let pc = cur.trailing_zeros() as usize;
                cur &= cur - 1;
                if self.consumes(pc, c) {
                    add_epsilon_bits(&self.ops, pc + 1, &mut next);
                }
            }
            if next == 0 {
                return false;
            }
            cur = next;
        }
        // `Match` is the last op.
        cur >> (self.ops.len() - 1) == 1
    }

    /// The same for patterns of any length.
    fn is_match_lists(&self, path: &str) -> bool {
        let n = self.ops.len();
        let mut cur = Vec::with_capacity(16);
        let mut next = Vec::with_capacity(16);
        let mut stack = Vec::with_capacity(16);
        let mut seen = vec![0u32; n];
        let mut gen = 1u32;

        add_epsilon(&self.ops, 0, &mut cur, &mut stack, &mut seen, gen);

        for raw_c in path.chars() {
            if cur.is_empty() {
                return false;
            }
            let c = if !self.has_literal_backslash && raw_c == '\\' { '/' } else { raw_c };
            gen = gen.wrapping_add(1);
            if gen == 0 {
                seen.fill(0);
                gen = 1;
            }
            next.clear();
            for &pc in &cur {
                if self.consumes(pc, c) {
                    add_epsilon(&self.ops, pc + 1, &mut next, &mut stack, &mut seen, gen);
                }
            }
            std::mem::swap(&mut cur, &mut next);
        }

        cur.iter().any(|&pc| matches!(self.ops[pc], Op::Match))
    }
}

/// The longest run of characters that no matching path can do without: `dist/` for
/// `**/dist/**`. An alternate only ends a run; what is in it is not looked at.
fn needed_text(tokens: &[Token]) -> String {
    let fixed_char = |tok: &Token| match tok {
        Token::Literal(c) => Some(*c),
        // Both begin with a separator, whatever comes after it.
        Token::RecursiveSuffix | Token::RecursiveZeroOrMore => Some('/'),
        _ => None,
    };
    // Only the last token of a run can be something else than a literal.
    let runs = tokens.split_inclusive(|tok| !matches!(tok, Token::Literal(_)));
    let longest = runs.max_by_key(|run| run.iter().filter_map(fixed_char).count());
    longest.unwrap_or_default().iter().filter_map(fixed_char).collect()
}

/// Adds the state `start`, and all that follow it without a character, to `seen`.
fn add_epsilon_bits(ops: &[Op], start: usize, seen: &mut u128) {
    let mut todo = (1u128 << start) & !*seen;
    while todo != 0 {
        let pc = todo.trailing_zeros() as usize;
        todo &= todo - 1;
        *seen |= 1 << pc;
        match ops[pc] {
            Op::Split(a, b) => todo |= ((1 << a) | (1 << b)) & !*seen,
            Op::Jump(target) => todo |= (1 << target) & !*seen,
            Op::Char(_) | Op::AnyNonSep | Op::AnyChar | Op::Class { .. } | Op::Match => {}
        }
    }
}

/// The same with lists. `stack` is only room to work in; it is empty before and after.
fn add_epsilon(
    ops: &[Op],
    start: usize,
    list: &mut Vec<usize>,
    stack: &mut Vec<usize>,
    seen: &mut [u32],
    gen: u32,
) {
    stack.push(start);
    while let Some(pc) = stack.pop() {
        if seen[pc] == gen {
            continue;
        }
        seen[pc] = gen;
        match ops[pc] {
            Op::Split(a, b) => {
                stack.push(b);
                stack.push(a);
            }
            Op::Jump(target) => stack.push(target),
            Op::Char(_) | Op::AnyNonSep | Op::AnyChar | Op::Class { .. } | Op::Match => {
                list.push(pc);
            }
        }
    }
}

fn emit_recursive_prefix(ops: &mut Vec<Op>) {
    // Matches "" or ".* /" (identical to `(?:/?|.*/)`).
    let s = ops.len();
    ops.push(Op::Split(s + 1, s + 5));
    ops.push(Op::Split(s + 2, s + 4));
    ops.push(Op::AnyChar);
    ops.push(Op::Jump(s + 1));
    ops.push(Op::Char('/'));
}

fn emit_tokens(tokens: &[Token], ops: &mut Vec<Op>, has_literal_backslash: &mut bool) {
    for tok in tokens {
        match tok {
            Token::Literal(c) => {
                if *c == '\\' {
                    *has_literal_backslash = true;
                }
                ops.push(Op::Char(*c));
            }
            Token::Any => ops.push(Op::AnyNonSep),
            Token::ZeroOrMore => {
                let s = ops.len();
                ops.push(Op::Split(s + 1, s + 3));
                ops.push(Op::AnyNonSep);
                ops.push(Op::Jump(s));
            }
            Token::RecursivePrefix => emit_recursive_prefix(ops),
            Token::RecursiveSuffix => {
                ops.push(Op::Char('/'));
                let s = ops.len();
                ops.push(Op::Split(s + 1, s + 3));
                ops.push(Op::AnyChar);
                ops.push(Op::Jump(s));
            }
            Token::RecursiveZeroOrMore => {
                ops.push(Op::Char('/'));
                emit_recursive_prefix(ops);
            }
            Token::Class { negated, ranges } => {
                if ranges.iter().any(|&(a, b)| a <= '\\' && '\\' <= b) {
                    *has_literal_backslash = true;
                }
                ops.push(Op::Class { negated: *negated, ranges: ranges.clone() });
            }
            Token::Alternates(branches) => {
                let non_empty: Vec<&[Token]> =
                    branches.iter().filter(|b| !b.is_empty()).map(Vec::as_slice).collect();
                match non_empty.as_slice() {
                    [] => {}
                    [only] => emit_tokens(only, ops, has_literal_backslash),
                    many => {
                        let mut end_jumps = Vec::with_capacity(many.len() - 1);
                        for (idx, branch) in many.iter().enumerate() {
                            if idx + 1 < many.len() {
                                let split_pc = ops.len();
                                ops.push(Op::Split(split_pc + 1, 0));
                                emit_tokens(branch, ops, has_literal_backslash);
                                let jump_pc = ops.len();
                                ops.push(Op::Jump(0));
                                end_jumps.push(jump_pc);
                                let next_branch = ops.len();
                                ops[split_pc] = Op::Split(split_pc + 1, next_branch);
                            } else {
                                emit_tokens(branch, ops, has_literal_backslash);
                            }
                        }
                        let after = ops.len();
                        for jump_pc in end_jumps {
                            ops[jump_pc] = Op::Jump(after);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_paths_and_basic_wildcards() {
        let exact = FastGlob::new("pnpm-lock.yaml").unwrap();
        assert!(exact.is_match("pnpm-lock.yaml"));
        assert!(!exact.is_match("sub/pnpm-lock.yaml"));

        let prefix = FastGlob::new(".env*").unwrap();
        assert!(prefix.is_match(".env"));
        assert!(prefix.is_match(".env.local"));
        assert!(!prefix.is_match(".env/secret"));

        let suffix = FastGlob::new("*.ts").unwrap();
        assert!(suffix.is_match("a.ts"));
        assert!(!suffix.is_match("src/a.ts"));

        let any_exact = FastGlob::new("**/pnpm-lock.yaml").unwrap();
        assert!(any_exact.is_match("pnpm-lock.yaml"));
        assert!(any_exact.is_match("apps/web/pnpm-lock.yaml"));
        assert!(!any_exact.is_match("apps/web/my-pnpm-lock.yaml"));

        let any_prefix = FastGlob::new("**/.env*").unwrap();
        assert!(any_prefix.is_match(".env"));
        assert!(any_prefix.is_match("services/api/.env.prod"));
        assert!(!any_prefix.is_match("services/api/env.prod"));

        let any_suffix = FastGlob::new("**/*.gen.ts").unwrap();
        assert!(any_suffix.is_match("foo.gen.ts"));
        assert!(any_suffix.is_match("a/b/c.gen.ts"));
        assert!(!any_suffix.is_match("a/b/c.ts"));

        let dir_any = FastGlob::new("services/**").unwrap();
        assert!(dir_any.is_match("services/a.ts"));
        assert!(dir_any.is_match("services/api/src/a.ts"));
        assert!(!dir_any.is_match("services"));
        assert!(!dir_any.is_match("services-extra/a.ts"));

        let all = FastGlob::new("**").unwrap();
        assert!(all.is_match(""));
        assert!(all.is_match("a"));
        assert!(all.is_match("a/b/c"));
    }

    #[test]
    fn double_star_segment_boundaries() {
        let mid = FastGlob::new("services/**/src/**/*.ts").unwrap();
        assert!(mid.is_match("services/src/a.ts"));
        assert!(mid.is_match("services/billing/src/invoice.ts"));
        assert!(mid.is_match("services/a/b/src/c/d/invoice.ts"));
        assert!(!mid.is_match("services-x/src/a.ts"));
        assert!(!mid.is_match("services/xsrc/a.ts"));
        assert!(!mid.is_match("services/src/a.js"));

        // Non-segment `**` acts like `*` (does not cross `/`).
        let inline = FastGlob::new("a**b").unwrap();
        assert!(inline.is_match("ab"));
        assert!(inline.is_match("axxxb"));
        assert!(!inline.is_match("a/b"));

        let prefix_star = FastGlob::new("**foo").unwrap();
        assert!(prefix_star.is_match("foo"));
        assert!(prefix_star.is_match("barfoo"));
        assert!(!prefix_star.is_match("dir/foo"));

        let suffix_star = FastGlob::new("foo**").unwrap();
        assert!(suffix_star.is_match("foo"));
        assert!(suffix_star.is_match("foobar"));
        assert!(!suffix_star.is_match("foo/bar"));

        // Single `*` never crosses `/`.
        let one = FastGlob::new("services/*/migrations/*.sql").unwrap();
        assert!(one.is_match("services/api/migrations/001.sql"));
        assert!(!one.is_match("services/api/sub/migrations/001.sql"));
        assert!(!one.is_match("services/migrations/001.sql"));

        // Question mark never matches `/`.
        let q = FastGlob::new("a?b").unwrap();
        assert!(q.is_match("axb"));
        assert!(q.is_match("aé b".trim_end_matches(" b").to_owned().as_str()) || q.is_match("aéb"));
        assert!(!q.is_match("a/b"));
        assert!(!q.is_match("ab"));
    }

    #[test]
    fn character_classes_and_negation() {
        let range = FastGlob::new("file[0-9].txt").unwrap();
        assert!(range.is_match("file0.txt"));
        assert!(range.is_match("file9.txt"));
        assert!(!range.is_match("filea.txt"));

        let neg_bang = FastGlob::new("a[!0-9]b").unwrap();
        assert!(neg_bang.is_match("axb"));
        assert!(!neg_bang.is_match("a5b"));
        // Negated class must never match `/` (literal_separator = true).
        assert!(!neg_bang.is_match("a/b"));

        let neg_caret = FastGlob::new("a[^a-z]b").unwrap();
        assert!(neg_caret.is_match("a9b"));
        assert!(!neg_caret.is_match("azb"));
        assert!(!neg_caret.is_match("a/b"));

        // Range spanning `/` ('.' = 46, '/' = 47, '0' = 48) excludes '/'.
        let span_slash = FastGlob::new("a[.-0]b").unwrap();
        assert!(span_slash.is_match("a.b"));
        assert!(span_slash.is_match("a0b"));
        assert!(!span_slash.is_match("a/b"));

        // Leading `]` and leading/trailing `-` are literals.
        let lit_bracket = FastGlob::new("a[]x]b").unwrap();
        assert!(lit_bracket.is_match("a]b"));
        assert!(lit_bracket.is_match("axb"));

        let lit_dash = FastGlob::new("a[-z]b").unwrap();
        assert!(lit_dash.is_match("a-b"));
        assert!(lit_dash.is_match("azb"));

        let trail_dash = FastGlob::new("a[z-]b").unwrap();
        assert!(trail_dash.is_match("a-b"));
        assert!(trail_dash.is_match("azb"));

        // POSIX classes.
        let posix = FastGlob::new("v[[:digit:]][[:alpha:]].rs").unwrap();
        assert!(posix.is_match("v1a.rs"));
        assert!(!posix.is_match("vaa.rs"));
    }

    #[test]
    fn brace_expansion_and_nesting() {
        let simple = FastGlob::new("**/*.{ts,tsx}").unwrap();
        assert!(simple.is_match("a.ts"));
        assert!(simple.is_match("src/ui/App.tsx"));
        assert!(!simple.is_match("src/ui/App.js"));

        let nested = FastGlob::new("src/{api,web/{pages,components}}/*.{ts,{j,t}sx}").unwrap();
        assert!(nested.is_match("src/api/index.ts"));
        assert!(nested.is_match("src/web/pages/home.tsx"));
        assert!(nested.is_match("src/web/components/btn.jsx"));
        assert!(!nested.is_match("src/web/utils/a.ts"));

        // `**` inside braces.
        let rec_brace = FastGlob::new("{**/foo.ts,services/**}").unwrap();
        assert!(rec_brace.is_match("foo.ts"));
        assert!(rec_brace.is_match("a/b/foo.ts"));
        assert!(rec_brace.is_match("services/x/y.rs"));
        assert!(!rec_brace.is_match("other/bar.ts"));

        // Commas outside braces are literal.
        let comma = FastGlob::new("a,b.txt").unwrap();
        assert!(comma.is_match("a,b.txt"));
        assert!(!comma.is_match("a.txt"));

        // Chained braces compile linearly (no exponential blowup).
        let chained = "{a,b}".repeat(24);
        let g = FastGlob::new(&chained).unwrap();
        assert!(g.is_match(&"ab".repeat(12)));
        assert!(!g.is_match(&"ac".repeat(12)));
    }

    #[test]
    fn escaping_and_windows_posix_paths() {
        let esc_star = FastGlob::new(r"a\*b").unwrap();
        assert!(esc_star.is_match("a*b"));
        assert!(!esc_star.is_match("axb"));

        let esc_q = FastGlob::new(r"a\?b").unwrap();
        assert!(esc_q.is_match("a?b"));
        assert!(!esc_q.is_match("axb"));

        let esc_brace = FastGlob::new(r"a\{b,c\}").unwrap();
        assert!(esc_brace.is_match("a{b,c}"));
        assert!(!esc_brace.is_match("ab"));

        let esc_class = FastGlob::new(r"a\[b").unwrap();
        assert!(esc_class.is_match("a[b"));

        let esc_bs = FastGlob::new(r"a\\b").unwrap();
        assert!(esc_bs.is_match(r"a\b"));
        assert!(!esc_bs.is_match("a/b"));

        // Windows-style `\` separators in candidate paths match POSIX globs.
        let posix_glob = FastGlob::new("services/**/src/*.ts").unwrap();
        assert!(posix_glob.is_match("services/billing/src/invoice.ts"));
        assert!(posix_glob.is_match(r"services\billing\src\invoice.ts"));
        assert!(!posix_glob.is_match(r"services\billing\src\deep\invoice.ts"));

        let fast_glob = FastGlob::new("**/.env*").unwrap();
        assert!(fast_glob.is_match(r"services\api\.env.local"));
        assert!(FastGlob::matches_pattern("services/**", r"services\api\main.rs"));
        assert!(!FastGlob::matches_pattern("services/*.rs", r"services\api\main.rs"));
    }

    #[test]
    fn invalid_glob_syntax_errors() {
        for (pat, expect_substr) in [
            ("a/[", "unclosed character class"),
            ("a/[!abc", "unclosed character class"),
            ("a/[]", "unclosed character class"),
            ("a/[z-a]", "invalid character range"),
            ("a/{b,c", "unclosed alternate group"),
            ("a/b,c}", "unopened alternate group"),
            ("a/b\\", "dangling escape"),
            (&format!("{}a{}", "{".repeat(70), "}".repeat(70)), "too many nested"),
        ] {
            let err = FastGlob::new(pat).expect_err(&format!("should reject `{pat}`"));
            assert!(
                err.to_string().contains(expect_substr),
                "pattern `{pat}` error `{err}` did not contain `{expect_substr}`"
            );
            assert!(FastGlob::validate(pat).is_err());
            assert!(!FastGlob::matches_pattern(pat, pat));
        }
    }

    #[test]
    fn glob_set_and_recursive_edge_cases() {
        let nested_rec = FastGlob::new("a/**/**/b").unwrap();
        assert!(nested_rec.is_match("a/b"));
        assert!(nested_rec.is_match("a/x/y/b"));
        assert!(!nested_rec.is_match("a/x/c"));

        let brace_rec = FastGlob::new("a/{b,c/**}/d").unwrap();
        assert!(brace_rec.is_match("a/b/d"));
        assert!(brace_rec.is_match("a/c/x/y/d"));
        assert!(!brace_rec.is_match("a/c/d"));

        let trailing_dir = FastGlob::new("a/**/").unwrap();
        assert!(trailing_dir.is_match("a/"));
        assert!(trailing_dir.is_match("a/x/"));
        assert!(!trailing_dir.is_match("a/x"));

        let empty_alt = FastGlob::new("{a,}").unwrap();
        assert!(empty_alt.is_match("a"));
        assert!(!empty_alt.is_match(""));

        let neg_bracket = FastGlob::new("a[!]b]c").unwrap();
        assert!(neg_bracket.is_match("axc"));
        assert!(!neg_bracket.is_match("a]c"));
        assert!(!neg_bracket.is_match("abc"));
        assert!(!neg_bracket.is_match("a/c"));

        let set = GlobSet::compile_strict(&["src/**/*.ts".into(), "*.md".into()]).unwrap();
        assert!(!set.is_empty());
        assert!(set.is_match("src/a/b.ts"));
        assert!(set.is_match(r"src\a\b.ts"));
        assert!(set.is_match("README.md"));
        assert!(!set.is_match("docs/README.md"));

        assert!(GlobSet::compile_strict(&["ok.ts".into(), "bad/[".into()]).is_err());
        let lossy = GlobSet::compile_lossy(&["ok.ts".into(), "bad/[".into()]);
        assert!(lossy.is_match("ok.ts"));
        assert!(!lossy.is_match("bad/["));
        assert!(GlobSet::empty().is_empty());
    }

    fn nfa(pattern: &str) -> GlobNfa {
        GlobNfa::compile(&parse_tokens(pattern).unwrap())
    }

    #[test]
    fn needed_text_is_the_longest_text_no_match_can_lack() {
        for (pattern, needs) in [
            ("**/dist/**", "dist/"),
            ("src/**/dist/**", "dist/"),
            ("packages/**/src/*.ts", "packages/"),
            ("**/*.test.*", ".test."),
            (r"a\*b", "a*b"),
            ("ab?cde[xy]f", "cde"),
            // A text of only one branch must not count, nor may the runs around it join.
            ("{services,apps}/a", "/a"),
            ("a{services}bc", "bc"),
            ("**/", ""),
            ("*", ""),
        ] {
            assert_eq!(nfa(pattern).needs, needs, "{pattern}");
        }
    }

    /// The globs that `ratchet init` writes into its own rules.
    #[test]
    fn default_excludes_match_whole_folders_and_test_files() {
        for dir in [
            "dist", "build", "vendor", "fixtures", "__fixtures__", "examples", "__tests__", "tests", "playground",
            "testdata",
        ] {
            let glob = FastGlob::new(&format!("**/{dir}/**")).unwrap();
            for path in ["{}/x", "{}/a/b.ts", "a/{}/x", "a/b/{}/c/d.ts", "é/{}/ü.ts", r"a\{}\b", r"{}\b", r"a\{}/b", "a/{}/"] {
                assert!(glob.is_match(&path.replace("{}", dir)), "{dir}: {path}");
            }
            for path in ["{}", "a/{}", "a/{}.ts", "my{}/x", "a/{}s2/x", "a/{}x", r"a\{}", r"a\my{}\b", "", "é.ts"] {
                assert!(!glob.is_match(&path.replace("{}", dir)), "{dir}: {path}");
            }
            assert!(!glob.is_match(&format!("a/{}/x", dir.to_uppercase())), "{dir}");
        }
        for kind in ["test", "spec"] {
            let glob = FastGlob::new(&format!("**/*.{kind}.*")).unwrap();
            for path in ["a.{}.ts", "src/a.{}.ts", ".{}.", "src/é.{}.é", r"src\a.{}.ts", "a/b.c.{}.d.ts"] {
                assert!(glob.is_match(&path.replace("{}", kind)), "{kind}: {path}");
            }
            for path in ["a.{}", "a.{}/b.ts", "a.{}./b.ts", "a{}.ts", r"a.{}.\b.ts", "a.{}s.ts"] {
                assert!(!glob.is_match(&path.replace("{}", kind)), "{kind}: {path}");
            }
            assert!(!glob.is_match(&format!("a.{}.ts", kind.to_uppercase())), "{kind}");
        }
    }

    #[test]
    fn patterns_around_the_bit_limit_match_alike() {
        // `**/` is five ops, `?` and each letter one, `Match` the last.
        for letters in 119..=124 {
            let glob = nfa(&format!("**/?{}", "a".repeat(letters)));
            assert_eq!(glob.ops.len(), letters + 7);
            for (path, want) in [
                (format!("d/é{}", "a".repeat(letters)), true),
                (format!(r"d\x{}", "a".repeat(letters)), true),
                ("a".repeat(letters + 1), true),
                ("a".repeat(letters), false),
                (format!("{}b", "a".repeat(letters)), false),
                (format!("d/{}", "a".repeat(letters + 2)), false),
            ] {
                assert_eq!(glob.is_match(&path), want, "{letters}: {path}");
                assert_eq!(glob.is_match_lists(&path), want, "{letters}: {path}");
            }
        }
    }

    /// Written answers for every kind of step a pattern can have. The random test below
    /// compares ways that share the test of one character, so it cannot see a change there.
    #[test]
    fn each_kind_of_step_matches_these_paths_and_no_other() {
        let paths = [
            "", "a", "b", "A", "é", "ab", "-", "*", "/", "a/", "/a", "a/b", "a/c/b", "a/c", r"\", r"a\b", "a0b", "acb",
        ];
        let answers: &[(&str, &[&str])] = &[
            ("?", &["a", "b", "A", "é", "-", "*"]),
            ("??", &["ab"]),
            ("*", &["", "a", "b", "A", "é", "ab", "-", "*", "a0b", "acb"]),
            ("a*", &["a", "ab", "a0b", "acb"]),
            ("a?b", &["a0b", "acb"]),
            ("a*b", &["ab", "a0b", "acb"]),
            ("a**b", &["ab", "a0b", "acb"]),
            ("**/?", &["a", "b", "A", "é", "-", "*", "/a", "a/b", "a/c/b", "a/c", r"a\b"]),
            ("a/**", &["a/", "a/b", "a/c/b", "a/c", r"a\b"]),
            ("a/**/b", &["a/b", "a/c/b", r"a\b"]),
            ("[ab]", &["a", "b"]),
            ("[!a]", &["b", "A", "é", "-", "*"]),
            ("[^a-z]", &["A", "é", "-", "*"]),
            ("[a-]", &["a", "-"]),
            ("[a-é]", &["a", "b", "é"]),
            ("a[.-0]b", &["a0b"]),
            ("a[!c]b", &["a0b"]),
            (r"a[\]b", &[r"a\b"]),
            (r"a[!\]b", &["a0b", "acb"]),
            (r"a\\b", &[r"a\b"]),
            (r"\*", &["*"]),
            ("[[:lower:]]", &["a", "b"]),
            ("[[:punct:]]", &["-", "*", r"\"]),
            ("{a,b}", &["a", "b"]),
            ("{a,}", &["a"]),
            ("a{/,/c/}b", &["a/b", "a/c/b", r"a\b"]),
            ("{?,**/b}", &["a", "b", "A", "é", "-", "*", "a/b", "a/c/b", r"a\b"]),
        ];
        for (pattern, matching) in answers {
            let glob = nfa(pattern);
            for path in paths {
                let want = matching.contains(&path);
                assert_eq!(glob.is_match(path), want, "{pattern} on {path}");
                assert_eq!(glob.is_match_lists(path), want, "{pattern} on {path}");
            }
        }
    }

    /// The short cuts say what the plain lists say, for random patterns and paths.
    #[test]
    fn needed_text_and_bits_agree_with_the_lists() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut below = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 11) as usize % n
        };
        let pattern_parts = [
            "**/", "/**", "/**/", "**", "*", "?", "/", "a", "b", "A", ".", "ab", "dist", ".test.", "é", "{a,b}",
            "{a/,**/b}", "{,a}", "{dist/**,*.b}", "[ab]", "[!a]", "[a-é]", r"\\", r"\*",
        ];
        let path_parts = ["/", "/", "a", "b", "A", ".", "ab", r"\", "dist", ".test.", "é", "*", "c"];
        let (mut tried, mut matched) = (0, 0);
        for _ in 0..20_000 {
            let pattern: String = (0..1 + below(6)).map(|_| pattern_parts[below(pattern_parts.len())]).collect();
            let glob = FastGlob::new(&pattern).unwrap();
            let nfa = nfa(&pattern);
            for _ in 0..10 {
                let path: String = (0..below(8)).map(|_| path_parts[below(path_parts.len())]).collect();
                let want = nfa.is_match_lists(&path);
                assert_eq!(nfa.is_match_bits(&path), want, "{pattern} on {path}");
                assert_eq!(nfa.is_match(&path), want, "{pattern} on {path}");
                if matches!(glob.kind, GlobKind::Nfa(_)) {
                    assert_eq!(glob.is_match(&path), want, "{pattern} on {path}");
                }
                tried += 1;
                matched += usize::from(want);
            }
        }
        assert!(matched > tried / 100, "only {matched} of {tried} pairs match");
    }
}
