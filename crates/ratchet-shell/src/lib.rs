//! ratchet-shell: an iterative shell lexer for command boundaries, quoting,
//! `sh -c` and known launchers. Pure; never panics on any input.
//!
//! Two passes, both iterative:
//! 1. `tokenize` turns one script into words, operators, parentheses and
//!    redirections. Quotes and escapes are removed; the inner scripts of
//!    `$( ... )`, backticks and `<( ... )` are collected per word.
//! 2. `lex` walks the tokens with an explicit stack of frames (one per
//!    script: the command line, each `sh -c` script, each substitution) and,
//!    inside a frame, a stack of group contexts for `( ... )` and `{ ...; }`.
//!
//! Anything the lexer cannot follow is reported in `Lexed::opaque` instead of
//! being guessed.
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::rc::Rc;

pub use ratchet_core::types::{Operator, SimpleCommand};

/// Input longer than this is not lexed: `parse` returns an empty list (the
/// caller treats it as "no match" and records a fail-open).
pub const MAX_COMMAND_BYTES: usize = 64 * 1024;
/// `sh -c` / substitution nesting deeper than this is not followed.
pub const MAX_DEPTH: u8 = 8;
/// At most this many simple commands of the line are returned, and at most
/// this many of each other source (`Source`): the commands a launcher or a
/// nested script runs, and those of a second reading Ratchet makes. So a
/// reading never pushes a command typed on the line off the list.
pub const MAX_COMMANDS: usize = 4096;
/// At most this many commands are listed for one written simple command
/// (launcher chains such as `env env env ...`).
pub const MAX_UNWRAP: usize = 16;
/// Nested scripts are re-tokenized; the total is bounded by this many bytes.
const NESTED_BUDGET_BYTES: usize = 4 * MAX_COMMAND_BYTES;
/// Every path a command writes or reads is recorded: a target past any
/// fixed number would go unjudged. What bounds the lists is the line (each
/// path takes at least two of its bytes, and a copy or move names two paths
/// for each operand) and `Substitutions` for paths named through
/// variables. A list is kept free of repeats with a scan while it is this
/// short, and with one sorted pass at the end of `lex` once it is longer,
/// so that a command with many paths costs O(n log n), not O(n²).
const SCAN_TARGETS: usize = 64;
/// How many write targets of a command the hook resolves through symlinks
/// (past that a target is judged as typed). 0.3.0 kept no more than this
/// many, and what it did then still holds: a redirect after a group whose
/// last command has this many opens a command of its own (where it is
/// resolved), and a path named through a variable past it makes the line
/// opaque. Input redirects keep the same count.
const RESOLVED_TARGETS: usize = ratchet_core::action::RESOLVED_WRITE_TARGETS;

/// Why (part of) a command line could not be followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Opaque {
    /// Input longer than `MAX_COMMAND_BYTES`; nothing was lexed.
    TooLong,
    /// Nesting beyond `MAX_DEPTH`, a launcher chain beyond `MAX_UNWRAP`, or
    /// the nested-script budget was exhausted; the rest was not followed.
    TooDeep,
    /// More than `MAX_COMMANDS` simple commands of one source; the list
    /// of that source is cut.
    TooMany,
    /// A quote, substitution, group or here-document was not closed.
    Unterminated,
    /// A program word that is an expansion (`$CMD args`, `$(which npm) i`).
    DynamicProgram,
    /// Syntax the lexer only skims: `case`, function definitions, stray
    /// parentheses, and the script of a shell with a syntax of its own
    /// (`fish -c`, `csh -c`, `nu -c`), which is read as a POSIX one.
    Syntax,
    /// A shell reading its script from a pipe (`curl ... | sh`).
    StdinScript,
    /// More assignments than `MAX_SHELL_ENV`, or more carried text than
    /// `CARRY_BUDGET`, in one scope: the commands after that point are
    /// listed without the assignments made before them. Also: more paths,
    /// or more text, named through the line's variables than are worked
    /// out (`SUBSTITUTION_PATHS`, `SUBSTITUTION_BYTES`).
    CarryLimit,
    /// A path a command writes or reads names a variable the line sets to
    /// what it does not spell out: a command's output (`f=$(mktemp); echo
    /// x > "$f"`, `for f in $(ls); do rm "$f"; done`), or a change of the
    /// value the lexer does not work out (`"${f/a/b}"`).
    DynamicTarget,
    /// A path a command writes or reads is, or is beneath, a link that a
    /// command before it on the line makes (`ln -s .env a && echo x > a`).
    /// The link is not on disk yet for the hook to resolve, so the path is
    /// judged only as typed.
    NewLink,
}

/// Result of `lex`: the simple commands plus what could not be followed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lexed {
    pub commands: Vec<SimpleCommand>,
    /// Empty when the whole input was understood.
    pub opaque: BTreeSet<Opaque>,
}

impl Lexed {
    pub fn is_opaque(&self) -> bool {
        !self.opaque.is_empty()
    }
}

/// Splits a command line into its simple commands, in source order.
///
/// Handles: `&&`, `||`, `;`, newlines, `|`, `|&`, `&`; single and double
/// quotes and backslash escapes; leading `VAR=value` assignments (into
/// `env`); redirections (dropped from `args`); `( ... )` and `{ ...; }`
/// groups; `$( ... )` and backtick substitutions (their commands are listed
/// at `depth + 1`); `sh|bash|zsh|dash -c '<script>'` recursion (the script's
/// commands are listed at `depth + 1`, after the wrapper); launchers `env`,
/// `sudo`, `nohup`, `time`, `command`, `exec`, `nice`, `timeout <n>`,
/// `xargs` (the wrapped command is listed as its own simple command, after
/// the wrapper). `program` is the basename of the program word.
///
/// `piped`, `status_masked` and `operator_after` are set as documented on
/// `SimpleCommand`. Iterative (explicit stack), bounded by
/// `MAX_COMMAND_BYTES` and `MAX_DEPTH`. Unterminated quotes are closed at
/// end of input.
pub fn parse(command_line: &str) -> Vec<SimpleCommand> {
    lex(command_line).commands
}

/// Like `parse`, and also reports what the lexer could not follow.
///
/// Beyond `parse`'s documented forms this unwraps `eval '<script>'`,
/// `find ... -exec <cmd> ;`, `env -S '<script>'`, a here-document or
/// here-string fed to a shell (`bash <<EOF`), and the launchers `doas`,
/// `ionice`, `stdbuf`, `setsid`, `builtin`, `watch`, `chronic`,
/// `caffeinate`. Here-document bodies of other programs are data, except
/// the command substitutions in one whose delimiter is not quoted (`cat
/// <<EOF` with `$(cmd)` in it), which are listed. `#` comments are ignored. Shell keywords (`if`, `then`, `do`, ...) are
/// not listed as commands.
pub fn lex(command_line: &str) -> Lexed {
    let mut opaque = BTreeSet::new();
    let mut out: Vec<SimpleCommand> = Vec::new();
    if command_line.len() > MAX_COMMAND_BYTES {
        opaque.insert(Opaque::TooLong);
        return Lexed { commands: out, opaque };
    }
    let mut budget = NESTED_BUDGET_BYTES;
    let mut carry = Carry::new();
    let mut frames = vec![Frame::new(command_line, 0, false, false, false, Vec::new(), None, 0, &mut opaque)];
    let mut nested: Vec<Nested> = Vec::new();
    while let Some(frame) = frames.last_mut() {
        if carry.listed.full(frame.source) {
            opaque.insert(Opaque::TooMany);
            if frames.len() == 1 {
                break;
            }
            // A nested script of a source that is full is not read on;
            // the script around it is.
            frames.pop();
            continue;
        }
        if !frame.begun {
            frame.rebase(out.len());
        }
        let source = frame.source;
        nested.clear();
        if frame.step(&mut out, &mut opaque, &mut nested, &mut carry) {
            let left_at = frames.pop().and_then(|done| done.left_at);
            // `eval 'cd x'` moved the shell that ran it, or did not.
            if let (Some(left_at), Some(outer)) = (left_at, frames.last_mut()) {
                let dirs = outer.top().dirs.get_or_insert_with(|| Box::new(DirState::start()));
                for place in left_at {
                    add_place(&mut dirs.at, place);
                }
            }
        }
        for n in nested.drain(..).rev() {
            let source = if n.reading || source == Source::Reading { Source::Reading } else { Source::Nested };
            if carry.listed.full(source) {
                opaque.insert(Opaque::TooMany);
                continue;
            }
            if n.depth > MAX_DEPTH || n.script.len() > budget {
                opaque.insert(Opaque::TooDeep);
                continue;
            }
            budget -= n.script.len();
            let same_shell = n.same_shell;
            let loop_vars = n.loop_vars;
            frames.push(Frame::new(
                &n.script,
                n.depth,
                n.force_masked,
                n.conditional,
                n.pipefail,
                n.shell_env,
                n.dirs,
                out.len(),
                &mut opaque,
            ));
            if let Some(frame) = frames.last_mut() {
                frame.same_shell = same_shell;
                frame.source = source;
                frame.top().loop_vars = loop_vars;
            }
        }
    }
    if opaque.contains(&Opaque::TooMany) {
        // Flags of the commands already listed may be incomplete: be
        // conservative for evidence.
        for c in &mut out {
            c.status_masked = true;
        }
    }
    for cmd in &mut out {
        dedup_paths(&mut cmd.write_targets);
        dedup_paths(&mut cmd.write_trees);
        dedup_paths(&mut cmd.input_files);
        dedup_paths(&mut cmd.bound_reads);
    }
    note_new_links(&out, &mut opaque);
    Lexed { commands: out, opaque }
}

/// Marks the line `Opaque::NewLink` when a command writes or reads (as
/// `action::shell_read_targets` reads it) a path that is, or is beneath, a
/// link an earlier command on the line makes: `ln`, `cp -s` and `cp -l`.
/// Nothing is done on a line that makes no link; on one that does, each
/// later path costs a lookup per directory in it, O(log links) each.
fn note_new_links(commands: &[SimpleCommand], opaque: &mut BTreeSet<Opaque>) {
    let mut links: BTreeSet<String> = BTreeSet::new();
    for cmd in commands {
        if !links.is_empty() {
            let reads = ratchet_core::action::shell_read_targets(cmd);
            let mut hit = false;
            for path in cmd.write_targets.iter().chain(&reads) {
                cmd.each_place(path, |placed| hit = hit || under_link(&links, &tidy_path(placed)));
                if hit {
                    opaque.insert(Opaque::NewLink);
                    return;
                }
            }
        }
        for link in made_links(cmd) {
            cmd.each_place(&link, |placed| {
                links.insert(tidy_path(placed));
            });
        }
    }
}

/// The links `ln` (symbolic or hard), `cp -s` and `cp -l` make: the
/// destination, and the name of each source in it when it is (or may be)
/// a directory.
fn made_links(cmd: &SimpleCommand) -> Vec<String> {
    let makes = match cmd.program.as_str() {
        "ln" => true,
        "cp" => has_option("cp", &cmd.args, "sl", &["--symbolic-link", "--link"]),
        _ => false,
    };
    if !makes {
        return Vec::new();
    }
    let (target_dir, positionals) = copy_operands(&cmd.program, &cmd.args);
    let name_in = |dir: &str, src: &str| {
        let name = basename(src);
        (!name.is_empty()).then(|| join_dir_dest(dir, name))
    };
    let mut links = Vec::new();
    if let Some(dir) = target_dir {
        links.extend(positionals.iter().filter_map(|src| name_in(dir, src)));
    } else if let Some((&dest, sources)) = positionals.split_last() {
        if sources.is_empty() {
            // `ln -s ../shared/config.json` makes `config.json` here.
            links.extend(name_in(".", dest));
        } else {
            if sources.len() == 1 && !is_explicit_dir_dest(dest) {
                links.push(dest.to_owned());
            }
            links.extend(sources.iter().filter_map(|src| name_in(dest, src)));
        }
    }
    links
}

/// `path` without `.` and empty components (`./a//b/` is `a/b`). `..` is
/// kept: a link is named the way the line names it.
fn tidy_path(path: &str) -> String {
    let parts: Vec<&str> = path.split(['/', '\\']).filter(|p| !p.is_empty() && *p != ".").collect();
    let joined = parts.join("/");
    if path.starts_with('/') {
        format!("/{joined}")
    } else {
        joined
    }
}

/// True when `path` is one of `links` or beneath one.
fn under_link(links: &BTreeSet<String>, path: &str) -> bool {
    links.contains(path) || path.match_indices('/').any(|(at, _)| at > 0 && links.contains(&path[..at]))
}

/// Splits one string into shell words with quotes and escapes removed and
/// no operator handling (used for `require.commands` heads and fixtures).
pub fn split_words(s: &str) -> Vec<String> {
    let b = s.as_bytes();
    let mut words = Vec::new();
    let mut cur: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\n' | b'\r' => {
                if let Some(w) = cur.take() {
                    words.push(lossy(w));
                }
                i += 1;
            }
            b'\\' => {
                if let Some(&n) = b.get(i + 1) {
                    cur.get_or_insert_with(Vec::new).push(n);
                }
                i += 2;
            }
            b'\'' => {
                let end = find_byte(b, i + 1, b'\'').unwrap_or(b.len());
                cur.get_or_insert_with(Vec::new).extend_from_slice(&b[i + 1..end]);
                i = end + 1;
            }
            b'"' => {
                let w = cur.get_or_insert_with(Vec::new);
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' && matches!(b.get(i + 1), Some(b'$' | b'`' | b'"' | b'\\')) {
                        i += 1;
                    }
                    w.push(b[i]);
                    i += 1;
                }
                i += 1;
            }
            c => {
                cur.get_or_insert_with(Vec::new).push(c);
                i += 1;
            }
        }
    }
    if let Some(w) = cur {
        words.push(lossy(w));
    }
    words
}

/// Basename of a path or program word: the part after the last `/` or `\`.
pub fn basename(program: &str) -> &str {
    program.rsplit(['/', '\\']).next().unwrap_or(program)
}

/// Normalizes a program word to its executable name: takes the basename
/// (after `/` or `\`) and strips a trailing `.exe`, `.cmd`, or `.bat`
/// extension case-insensitively (when a non-empty stem precedes it),
/// lowercasing the stem when a Windows extension was stripped.
pub fn normalize_program(raw: &str) -> Cow<'_, str> {
    let base = basename(raw);
    if base.len() > 4 {
        let split = base.len() - 4;
        if base.is_char_boundary(split) {
            let (stem, ext) = base.split_at(split);
            if ext.eq_ignore_ascii_case(".exe")
                || ext.eq_ignore_ascii_case(".cmd")
                || ext.eq_ignore_ascii_case(".bat")
            {
                return if stem.bytes().any(|b| b.is_ascii_uppercase()) {
                    Cow::Owned(stem.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(stem)
                };
            }
        }
    }
    Cow::Borrowed(base)
}

fn lossy(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

fn find_byte(b: &[u8], from: usize, needle: u8) -> Option<usize> {
    b.get(from..)?.iter().position(|&c| c == needle).map(|p| p + from)
}

// ---------------------------------------------------------------------------
// Pass 1: tokens
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct Word {
    /// Unquoted text; expansions are kept as written.
    text: String,
    /// Any quote or escape was used (such a word is never a keyword).
    quoted: bool,
    /// Contains an expansion (`$x`, `${x}`, `$( )`, backticks).
    dynamic: bool,
    /// Length of `text` right after the last expansion.
    last_dyn_end: usize,
    /// `NAME=value` / `NAME+=value`: (end of name, start of value).
    assign: Option<(usize, usize)>,
    /// Inner scripts of command substitutions in this word.
    subs: Vec<String>,
}

impl Word {
    fn plain(&self) -> bool {
        !self.quoted && !self.dynamic
    }

    fn assignment(&self) -> Option<(String, String)> {
        let (name_end, val_start) = self.assign?;
        Some((self.text.get(..name_end)?.to_owned(), self.text.get(val_start..)?.to_owned()))
    }

    /// `NAME+=value`: the value is added to what `NAME` holds.
    fn appends(&self) -> bool {
        self.assign.is_some_and(|(name_end, val_start)| val_start == name_end + 2)
    }
}

#[derive(Debug)]
enum Tok {
    Word(Word),
    Op(Operator),
    LParen,
    RParen,
    /// A non-output redirection target (kept only for its substitutions).
    Redirect(Word),
    /// An input redirection source (`< file`).
    InputRedirect(Word),
    /// A read-write redirection (`<> file`): both of the above.
    ReadWriteRedirect(Word),
    /// An output redirection target (`>`, `>>`, `>|`, `&>`, `&>>`, `1>`, `2>`).
    OutputRedirect(Word),
    HereString(Word),
    /// Index into the here-document bodies.
    Heredoc(usize),
    Taken,
}

#[derive(Default)]
struct WordBuf {
    bytes: Vec<u8>,
    quoted: bool,
    dynamic: bool,
    last_dyn_end: usize,
    assign: Option<(usize, usize)>,
    name_ok: bool,
    subs: Vec<String>,
}

#[derive(Clone, Copy)]
enum Redir {
    Plain,
    /// `< file`: the command reads the file on its standard input.
    Input,
    /// `<> file`: opened for reading and writing.
    ReadWrite,
    Output,
    OutputDup,
    HereString,
    Heredoc { strip_tabs: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    /// `$( ... )`, `<( ... )`: commands, with here-documents of their own.
    Subst,
    /// `( ... )` among those commands.
    Group,
    /// `(( ... ))` and `$(( ... ))`, where `<<` shifts.
    Arith,
    Brace,
    DQuote,
    Backtick,
}

/// Finds the closer matching an opener whose body starts at `start`.
/// Returns the index of the closer (or `b.len()`) and whether the body was
/// read.
///
/// The body of a here-document in a `$( ... )` is text, and so is a comment:
/// a quote or a parenthesis in it opens nothing (`git commit -m "$(cat
/// <<'EOF'`, then a message with an apostrophe). When no closer is found that
/// way, the body is read once more with neither, and a closer found then is
/// returned with `false`: the line is not understood, and what follows the
/// closer must not be lost with it. `misses` counts those second readings
/// and the `<<` that no line closes, since each costs a look through the
/// rest of `b`; past `MAX_SCAN_MISSES` there is only the plain reading.
fn scan_balanced(b: &[u8], start: usize, initial: St, misses: &mut usize) -> (usize, bool) {
    if *misses >= MAX_SCAN_MISSES {
        return scan_closer(b, start, initial, None);
    }
    let (end, closed) = scan_closer(b, start, initial, Some(&mut *misses));
    if closed {
        return (end, true);
    }
    *misses += 1;
    (scan_closer(b, start, initial, None).0, false)
}

/// `scan_balanced` in one reading: with here-documents and comments, or,
/// when `misses` is None, with neither. A `<<` whose closing line is not
/// there is not taken for a here-document, and what follows it is read as
/// commands. Iterative: nesting lives in a heap stack.
fn scan_closer(b: &[u8], start: usize, initial: St, mut misses: Option<&mut usize>) -> (usize, bool) {
    // Each opener, with where in the stack the `Subst` round it is (itself,
    // for a `Subst`).
    let mut stack = vec![(initial, 0usize)];
    // The here-documents whose bodies start at the next line break of the
    // `Subst` they are in (its place in the stack).
    let mut due: Vec<(usize, ScannedHeredoc)> = Vec::new();
    let mut i = start;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        let (top, subst) = *stack.last().unwrap_or(&(initial, 0));
        if c == b'\\' {
            i += 2;
            continue;
        }
        // What the `(` at `at` after a `$` opens.
        let after_dollar = |at: usize| if b.get(at + 1) == Some(&b'(') { St::Arith } else { St::Subst };
        match top {
            St::DQuote => match c {
                b'"' => {
                    stack.pop();
                }
                b'$' if next == Some(b'(') => {
                    stack.push((after_dollar(i + 1), stack.len()));
                    i += 1;
                }
                b'$' if next == Some(b'{') => {
                    stack.push((St::Brace, subst));
                    i += 1;
                }
                b'`' => stack.push((St::Backtick, subst)),
                _ => {}
            },
            St::Backtick => {
                if c == b'`' {
                    stack.pop();
                    if stack.is_empty() {
                        return (i, true);
                    }
                }
            }
            St::Subst | St::Group | St::Arith | St::Brace => match c {
                b'\'' if top != St::Brace || !stack.iter().any(|(kind, _)| *kind == St::DQuote) => {
                    i = find_byte(b, i + 1, b'\'').unwrap_or(b.len());
                }
                b'"' => stack.push((St::DQuote, subst)),
                b'`' => stack.push((St::Backtick, subst)),
                b'$' if next == Some(b'{') => {
                    stack.push((St::Brace, subst));
                    i += 1;
                }
                b'(' if top != St::Brace || (i > start && b[i - 1] == b'$') => {
                    let prev = if i > start { b[i - 1] } else { b'(' };
                    let kind = match prev {
                        b'$' => after_dollar(i),
                        _ if top == St::Arith => St::Arith,
                        b'<' | b'>' => St::Subst,
                        _ if next == Some(b'(') => St::Arith,
                        _ => St::Group,
                    };
                    stack.push((kind, if kind == St::Subst { stack.len() } else { subst }));
                }
                b')' if top != St::Brace => {
                    stack.pop();
                    if stack.is_empty() {
                        return (i, true);
                    }
                    if top == St::Subst {
                        while due.last().is_some_and(|(of, _)| *of == subst) {
                            due.pop();
                        }
                    }
                }
                b'#' if misses.is_some()
                    && matches!(top, St::Subst | St::Group)
                    && starts_comment(b, start, i, top == St::Subst) =>
                {
                    i = find_byte(b, i, b'\n').unwrap_or(b.len());
                    continue;
                }
                b'<' if next == Some(b'<') && matches!(top, St::Subst | St::Group) => {
                    if b.get(i + 2) == Some(&b'<') {
                        i += 3;
                        continue;
                    }
                    if misses.as_ref().is_some_and(|m| **m < MAX_SCAN_MISSES) {
                        if let Some((heredoc, end)) = ScannedHeredoc::after_operator(b, i + 2) {
                            due.push((subst, heredoc));
                            i = end;
                            continue;
                        }
                    }
                }
                b'\n' if matches!(top, St::Subst | St::Group) && due.last().is_some_and(|(of, _)| *of == subst) => {
                    let first = due.iter().rposition(|(of, _)| *of != subst).map_or(0, |at| at + 1);
                    i += 1;
                    for (_, heredoc) in due.drain(first..) {
                        let Some(end) = heredoc.end(b, i) else {
                            if let Some(m) = misses.as_mut() {
                                **m += 1;
                            }
                            break;
                        };
                        i = end;
                    }
                    continue;
                }
                b'}' if top == St::Brace => {
                    stack.pop();
                    if stack.is_empty() {
                        return (i, true);
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    (b.len(), false)
}

/// How often in one script `scan_balanced` looks for a closing line or a
/// closer that is not there.
const MAX_SCAN_MISSES: usize = 16;

/// Where the expression of an arithmetic expansion ends whose `$((` ends
/// before `from`: at its `)`, with the `)` of the `$(` right after it. None
/// when they do not stand so: the shell then runs what is in the `$(`, a
/// command group first (`$((npm i); ls)`).
fn arithmetic_end(b: &[u8], from: usize, misses: &mut usize) -> Option<usize> {
    let (end, ok) = scan_balanced(b, from, St::Arith, misses);
    (ok && b.get(end + 1) == Some(&b')')).then_some(end)
}

/// Whether the `#` at `at`, among commands that start at `start`, starts a
/// comment: it starts a word. `in_subst` when the innermost opener is a
/// `$(` or a `<(`. After a parenthesis that is part of a word (`*(#qN)` in
/// zsh, `@(#a|b)`), and after any `)`, it is not taken for one.
fn starts_comment(b: &[u8], start: usize, at: usize, in_subst: bool) -> bool {
    let mut i = at;
    while i > start {
        let prev = b[i - 1];
        let escaped = b[start..i - 1].iter().rev().take_while(|c| **c == b'\\').count() % 2 == 1;
        match prev {
            // A continued line: what is before it decides.
            b'\n' if escaped => i -= 2,
            _ if escaped => return false,
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' => return true,
            b'(' if in_subst => return true,
            b'(' => i -= 1,
            _ => return false,
        }
    }
    true
}

/// A here-document as `scan_balanced` steps over it. `Tokenizer` reads the
/// script it is in afterwards, with the here-document.
struct ScannedHeredoc {
    delim: Vec<u8>,
    strip_tabs: bool,
}

impl ScannedHeredoc {
    /// The here-document whose `<<` ends at `at`, and where its delimiter
    /// ends. None when no delimiter is there, or one with an expansion.
    fn after_operator(b: &[u8], at: usize) -> Option<(ScannedHeredoc, usize)> {
        let strip_tabs = b.get(at) == Some(&b'-');
        let mut i = at + usize::from(strip_tabs);
        while matches!(b.get(i), Some(b' ' | b'\t')) {
            i += 1;
        }
        let from = i;
        let mut delim = Vec::new();
        while let Some(&c) = b.get(i) {
            match c {
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' => break,
                b'\'' | b'"' => {
                    let quoted = &b[i + 1..find_byte(b, i + 1, c)?];
                    if c == b'"' && quoted.iter().any(|q| matches!(q, b'\\' | b'$' | b'`')) {
                        return None;
                    }
                    delim.extend_from_slice(quoted);
                    i += quoted.len() + 2;
                }
                b'\\' => {
                    delim.push(*b.get(i + 1).filter(|n| **n != b'\n')?);
                    i += 2;
                }
                b'$' | b'`' => return None,
                _ => {
                    delim.push(c);
                    i += 1;
                }
            }
        }
        (i > from).then_some((ScannedHeredoc { delim, strip_tabs }, i))
    }

    /// Where the script goes on after the body that starts at `from`: past
    /// the closing line, or, as in bash, after the delimiter that starts a
    /// line with a `)` further on in it (`EOF)`). O(length of the body).
    fn end(&self, b: &[u8], from: usize) -> Option<usize> {
        let mut at = from;
        while at < b.len() {
            let end = find_byte(b, at, b'\n').unwrap_or(b.len());
            let tabs = if self.strip_tabs { b[at..end].iter().take_while(|c| **c == b'\t').count() } else { 0 };
            if let Some(rest) = b[at + tabs..end].strip_prefix(self.delim.as_slice()) {
                if rest.iter().all(|c| *c == b'\r') {
                    return Some((end + 1).min(b.len()));
                }
                if rest.contains(&b')') {
                    return Some(end - rest.len());
                }
            }
            at = end + 1;
        }
        None
    }
}

/// Not yet known, in `ParenMemo`.
const SCAN_UNKNOWN: u32 = u32::MAX;
/// Never closed, in `ParenMemo`.
const SCAN_OPEN: u32 = u32::MAX - 1;

/// Where each opener of a script closes, as far as the `(( ... ))` test
/// has read: for the `(` at `k`, where `scan_closer(b, k + 1, St::Arith,
/// None)` ends (every parenthesis is an `St::Arith` here: no here-document
/// or comment is looked for in a `$( ... )` inside the arithmetic), and so
/// for every other opener a scan meets (the `(` of `$(`, the `{` of `${`, a
/// `"`, a backquote). A scan reads the body of an opener the
/// same way wherever it meets it, given only whether a double-quoted string
/// is around it (which decides how a `'` in `${ }` is read), so each opener
/// is recorded under that too (`2 * k + 1` when inside one). A scan records
/// every opener it reads and steps over one already recorded, so the body
/// of each is read once and the test reads a line of many `((` in about
/// one pass. `work` counts the bytes read: past `WORK_PER_BYTE` times the
/// length, and at least `MIN_WORK`, the test stops.
struct ParenMemo {
    close: Vec<u32>,
    work: usize,
}

impl ParenMemo {
    const WORK_PER_BYTE: usize = 8;
    /// Enough for every line of up to a few thousand bytes whatever it
    /// holds (a scan from each `(` to the end of such a line), so the test
    /// gives up only on a long line.
    const MIN_WORK: usize = 1 << 22;

    fn new(len: usize) -> ParenMemo {
        ParenMemo { close: vec![SCAN_UNKNOWN; 2 * len], work: 0 }
    }

    /// Where the `(` at `open` closes (`Ok(None)`: it does not), or `Err`
    /// once the test has read more than its share.
    fn close(&mut self, b: &[u8], open: usize) -> Result<Option<usize>, ()> {
        match self.close.get(2 * open).copied() {
            None | Some(SCAN_OPEN) => return Ok(None),
            Some(SCAN_UNKNOWN) => {}
            Some(at) => return Ok(Some(at as usize)),
        }
        let limit = Self::WORK_PER_BYTE.saturating_mul(b.len()).max(Self::MIN_WORK);
        // (kind, where it is recorded in `close`)
        let mut stack: Vec<(St, usize)> = vec![(St::Arith, 2 * open)];
        let mut dquotes = 0usize;
        let start = open + 1;
        let mut i = start;
        let found = loop {
            if i >= b.len() {
                break None;
            }
            self.work += 1;
            if self.work > limit {
                return Err(());
            }
            let c = b[i];
            let next = b.get(i + 1).copied();
            let top = stack.last().map_or(St::Arith, |f| f.0);
            if c == b'\\' {
                i += 2;
                continue;
            }
            // An opener of `kind` whose delimiter is at `at`, or the
            // closer of the innermost one.
            let mut opener: Option<(St, usize)> = None;
            let mut closes = false;
            match top {
                St::DQuote => match c {
                    b'"' => closes = true,
                    b'$' if next == Some(b'(') => opener = Some((St::Arith, i + 1)),
                    b'$' if next == Some(b'{') => opener = Some((St::Brace, i + 1)),
                    b'`' => opener = Some((St::Backtick, i)),
                    _ => {}
                },
                St::Backtick => closes = c == b'`',
                St::Subst | St::Group | St::Arith | St::Brace => match c {
                    b'\'' if top == St::Arith || dquotes == 0 => {
                        let end = find_byte(b, i + 1, b'\'').unwrap_or(b.len());
                        self.work += end - i;
                        i = end;
                    }
                    b'"' => opener = Some((St::DQuote, i)),
                    b'`' => opener = Some((St::Backtick, i)),
                    b'$' if next == Some(b'{') => opener = Some((St::Brace, i + 1)),
                    b'(' if top == St::Arith || (i > start && b[i - 1] == b'$') => opener = Some((St::Arith, i)),
                    b')' => closes = top == St::Arith,
                    b'}' => closes = top == St::Brace,
                    _ => {}
                },
            }
            if closes {
                if let Some((kind, k)) = stack.pop() {
                    self.close[k] = i as u32;
                    if kind == St::DQuote {
                        dquotes -= 1;
                    }
                }
                if stack.is_empty() {
                    break Some(i);
                }
            } else if let Some((kind, at)) = opener {
                let k = 2 * at + usize::from(dquotes > 0);
                match self.close[k] {
                    SCAN_UNKNOWN => {
                        stack.push((kind, k));
                        if kind == St::DQuote {
                            dquotes += 1;
                        }
                        i = at;
                    }
                    // Its body never closes, so neither does anything
                    // around it.
                    SCAN_OPEN => {
                        i = b.len();
                        continue;
                    }
                    // Read already: on from where it closes.
                    end => i = end as usize,
                }
            }
            i += 1;
        };
        for (_, k) in stack {
            self.close[k] = SCAN_OPEN;
        }
        Ok(found)
    }
}

/// A here-document: its body, and the scripts of the command
/// substitutions in it, which the shell runs when the delimiter is not
/// quoted (`cat <<EOF` with `$(cmd)` in the body).
#[derive(Default)]
struct Heredoc {
    body: String,
    subs: Vec<String>,
}

/// A here-document whose body is still to be read.
struct PendingHeredoc {
    idx: usize,
    delim: String,
    strip_tabs: bool,
    /// The delimiter was quoted (`<<'EOF'`, `<<\EOF`): the body is
    /// taken as it is, without expansions.
    quoted: bool,
}

/// The scripts of the command substitutions in the body of a here-document
/// whose delimiter is not quoted: `$( ... )`, backticks, and `${ ... }` or
/// `$(( ... ))` with one inside. Quotes are plain characters there; a
/// backslash escapes `$`, a backtick and itself.
fn body_substitutions(body: &str, opaque: &mut BTreeSet<Opaque>) -> Vec<String> {
    let b = body.as_bytes();
    let mut subs = Vec::new();
    let mut misses = 0;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'$' if matches!(b.get(i + 1), Some(b'(' | b'{')) => {
                let arith = if b[i + 1] == b'(' && b.get(i + 2) == Some(&b'(') { arithmetic_end(b, i + 3, &mut misses) } else { None };
                let kind = if b[i + 1] == b'(' { St::Subst } else { St::Brace };
                let (inner, next) = match arith {
                    Some(end) => (body.get(i + 3..end), end + 2),
                    None => {
                        let (end, ok) = scan_balanced(b, i + 2, kind, &mut misses);
                        if !ok {
                            opaque.insert(Opaque::Unterminated);
                        }
                        (body.get(i + 2..end.min(b.len())), end + 1)
                    }
                };
                let inner = inner.unwrap_or("");
                if (arith.is_none() && kind == St::Subst) || inner.contains("$(") || inner.contains('`') {
                    subs.push(inner.to_owned());
                }
                i = next;
            }
            b'`' => {
                let mut inner: Vec<u8> = Vec::new();
                let mut j = i + 1;
                let mut closed = false;
                while j < b.len() {
                    match b[j] {
                        b'\\' if matches!(b.get(j + 1), Some(b'`' | b'\\' | b'$')) => {
                            inner.push(b[j + 1]);
                            j += 2;
                        }
                        b'`' => {
                            closed = true;
                            break;
                        }
                        c => {
                            inner.push(c);
                            j += 1;
                        }
                    }
                }
                if !closed {
                    opaque.insert(Opaque::Unterminated);
                }
                subs.push(lossy(inner));
                i = j + 1;
            }
            _ => i += 1,
        }
    }
    subs
}

/// The bytes bash 5 makes of the text between `$'` and its closing quote,
/// in a UTF-8 locale:
/// - `\a \b \e \E \f \n \r \t \v` the control characters, and `\\ \' \"
///   \?` the character itself;
/// - `\NNN` one to three octal digits, `\xHH` one or two hex digits (`\x`
///   with none is kept as written), `\x{H...}` any number of them, each
///   giving the low byte of the value;
/// - `\uHHHH` and `\UHHHHHHHH` (one digit or more) the character, encoded
///   as bash encodes it (up to six bytes; nothing past `\U7FFFFFFF`), or
///   kept as written with no digit;
/// - `\cX` the control character of the byte X (`\c?` is DEL), where
///   `\c\\` takes both backslashes and `\c` at the end is kept;
/// - a backslash before anything else is kept, with what follows it.
///
/// A NUL byte ends the value: bash's strings stop there (`$'np\0x'm` is
/// `npm`). O(length).
fn ansi_c_decode(s: &[u8]) -> Vec<u8> {
    let hex = |c: Option<&u8>| c.and_then(|&d| (d as char).to_digit(16));
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let Some(&e) = s.get(i + 1).filter(|_| c == b'\\') else {
            out.push(c);
            i += 1;
            continue;
        };
        i += 2;
        let byte = match e {
            b'a' => 0x07,
            b'b' => 0x08,
            b'e' | b'E' => 0x1b,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            b'\\' | b'\'' | b'"' | b'?' => e,
            b'0'..=b'7' => {
                let mut value = u32::from(e - b'0');
                for _ in 0..2 {
                    match s.get(i) {
                        Some(&d @ b'0'..=b'7') => {
                            value = value * 8 + u32::from(d - b'0');
                            i += 1;
                        }
                        _ => break,
                    }
                }
                (value & 0xff) as u8
            }
            b'x' if s.get(i) == Some(&b'{') => {
                i += 1;
                let mut value = 0;
                while let Some(d) = hex(s.get(i)) {
                    value = (value * 16 + d) & 0xff;
                    i += 1;
                }
                if s.get(i) == Some(&b'}') {
                    i += 1;
                }
                value as u8
            }
            b'x' => {
                let from = i;
                let mut value = 0;
                while i - from < 2 {
                    let Some(d) = hex(s.get(i)) else { break };
                    value = value * 16 + d;
                    i += 1;
                }
                if i == from {
                    out.extend_from_slice(b"\\x");
                    continue;
                }
                value as u8
            }
            b'u' | b'U' => {
                let max = if e == b'u' { 4 } else { 8 };
                let from = i;
                let mut value: u32 = 0;
                while i - from < max {
                    let Some(d) = hex(s.get(i)) else { break };
                    value = value * 16 + d;
                    i += 1;
                }
                if i == from {
                    out.extend_from_slice(&[b'\\', e]);
                    continue;
                }
                if value > 0x7f {
                    push_bash_utf8(&mut out, value);
                    continue;
                }
                value as u8
            }
            b'c' => {
                let Some(&x) = s.get(i) else {
                    out.extend_from_slice(b"\\c");
                    continue;
                };
                i += 1;
                if x == b'\\' && s.get(i) == Some(&b'\\') {
                    i += 1;
                }
                if x == b'?' {
                    0x7f
                } else {
                    x & 0x1f
                }
            }
            _ => {
                out.extend_from_slice(&[b'\\', e]);
                continue;
            }
        };
        if byte == 0 {
            break;
        }
        out.push(byte);
    }
    out
}

/// A code point above 0x7f as bash writes it for `\u` and `\U`: UTF-8, with
/// the old five and six byte forms past U+1FFFFF, and nothing past
/// 0x7FFFFFFF.
fn push_bash_utf8(out: &mut Vec<u8>, value: u32) {
    let (lead, extra): (u32, u32) = match value {
        0..=0x7ff => (0xc0, 1),
        0x800..=0xffff => (0xe0, 2),
        0x1_0000..=0x1f_ffff => (0xf0, 3),
        0x20_0000..=0x3ff_ffff => (0xf8, 4),
        0x400_0000..=0x7fff_ffff => (0xfc, 5),
        _ => return,
    };
    out.push((lead | (value >> (6 * extra))) as u8);
    for k in (0..extra).rev() {
        out.push((0x80 | ((value >> (6 * k)) & 0x3f)) as u8);
    }
}

struct Tokenizer<'a> {
    src: &'a str,
    b: &'a [u8],
    i: usize,
    toks: Vec<Tok>,
    heredocs: Vec<Heredoc>,
    pending: Vec<PendingHeredoc>,
    w: Option<WordBuf>,
    redir: Option<Redir>,
    /// The end of an arithmetic command `(( ... ))` being read, where
    /// `<<` shifts and opens no here-document.
    arith_until: usize,
    /// For the `(( ... ))` test, made at the first `((`.
    parens: Option<ParenMemo>,
    /// For `scan_balanced` and `read_heredocs`.
    scan_misses: usize,
    /// `src` is the list of an array (`array_substitutions`).
    in_array: bool,
    /// The parentheses of a pattern open in that list (`@(a|b)`).
    in_pattern: usize,
    /// That list has an operator or a parenthesis on its own.
    broken_array: bool,
    opaque: &'a mut BTreeSet<Opaque>,
}

fn tokenize(src: &str, opaque: &mut BTreeSet<Opaque>) -> (Vec<Tok>, Vec<Heredoc>) {
    let mut t = Tokenizer::new(src, opaque);
    t.run();
    (t.toks, t.heredocs)
}

/// The scripts of the substitutions in `list`, the text between the
/// parentheses of `name=( ... )`: the shell runs them to make the elements,
/// which are data. An array has no array in it, so this does not call itself.
///
/// With an operator among the elements (`name=(a && b`), bash refuses the
/// line and goes on with the next one, which may be in the list. The list
/// is then read as a script, and the line is opaque.
fn array_substitutions(list: &str, opaque: &mut BTreeSet<Opaque>) -> Vec<String> {
    if !list.contains(['(', '`', '&', '|', ';', '<', '>']) {
        return Vec::new();
    }
    let mut t = Tokenizer { in_array: true, ..Tokenizer::new(list, opaque) };
    t.run();
    let (toks, broken) = (t.toks, t.broken_array);
    if broken {
        opaque.insert(Opaque::Syntax);
        return vec![list.to_owned()];
    }
    let subs = toks.into_iter().map(|tok| if let Tok::Word(w) = tok { w.subs } else { Vec::new() });
    subs.flatten().collect()
}

impl<'a> Tokenizer<'a> {
    fn new(src: &'a str, opaque: &'a mut BTreeSet<Opaque>) -> Tokenizer<'a> {
        Tokenizer {
            src,
            b: src.as_bytes(),
            i: 0,
            toks: Vec::new(),
            heredocs: Vec::new(),
            pending: Vec::new(),
            w: None,
            redir: None,
            arith_until: 0,
            parens: None,
            scan_misses: 0,
            in_array: false,
            in_pattern: 0,
            broken_array: false,
            opaque,
        }
    }

    fn word(&mut self) -> &mut WordBuf {
        self.w.get_or_insert_with(|| WordBuf { name_ok: true, ..WordBuf::default() })
    }

    fn slice(&self, from: usize, to: usize) -> &'a str {
        let src: &'a str = self.src;
        src.get(from..to.min(src.len())).unwrap_or("")
    }

    /// Appends quoted literal bytes.
    fn lit(&mut self, from: usize, to: usize) {
        let b = self.b;
        let to = to.min(b.len());
        let w = self.word();
        w.quoted = true;
        if w.assign.is_none() {
            w.name_ok = false;
        }
        if from < to {
            w.bytes.extend_from_slice(&b[from..to]);
        }
    }

    /// Appends the raw text of an expansion.
    fn raw_dynamic(&mut self, from: usize, to: usize) {
        let b = self.b;
        let to = to.min(b.len());
        let w = self.word();
        if from < to {
            w.bytes.extend_from_slice(&b[from..to]);
        }
        w.dynamic = true;
        w.last_dyn_end = w.bytes.len();
        if w.assign.is_none() {
            w.name_ok = false;
        }
    }

    fn flush(&mut self) {
        let Some(w) = self.w.take() else { return };
        let word = Word {
            text: lossy(w.bytes),
            quoted: w.quoted,
            dynamic: w.dynamic,
            last_dyn_end: w.last_dyn_end,
            assign: w.assign,
            subs: w.subs,
        };
        let tok = match self.redir.take() {
            None => Tok::Word(word),
            Some(Redir::Plain) => Tok::Redirect(word),
            Some(Redir::Input) => Tok::InputRedirect(word),
            Some(Redir::ReadWrite) => Tok::ReadWriteRedirect(word),
            Some(Redir::Output) => Tok::OutputRedirect(word),
            Some(Redir::OutputDup) => {
                let is_fd = word.text == "-"
                    || (!word.text.is_empty() && word.text.bytes().all(|b| b.is_ascii_digit()));
                if is_fd {
                    Tok::Redirect(word)
                } else {
                    Tok::OutputRedirect(word)
                }
            }
            Some(Redir::HereString) => Tok::HereString(word),
            Some(Redir::Heredoc { strip_tabs }) => {
                let idx = self.heredocs.len();
                self.heredocs.push(Heredoc::default());
                self.pending.push(PendingHeredoc { idx, delim: word.text, strip_tabs, quoted: word.quoted });
                Tok::Heredoc(idx)
            }
        };
        self.toks.push(tok);
    }

    fn op(&mut self, op: Operator, width: usize) {
        self.broken_array = self.in_array;
        self.flush();
        self.redir = None;
        self.toks.push(Tok::Op(op));
        self.i += width;
    }

    fn read_heredocs(&mut self) {
        let mut pending = std::mem::take(&mut self.pending).into_iter();
        while let Some(PendingHeredoc { idx, delim, strip_tabs, quoted }) = pending.next() {
            let mut body = String::new();
            let mut closed = false;
            // The first line that starts with the delimiter and has a `)`
            // further on: the length of the body, and where the line goes on.
            let mut in_group: Option<(usize, usize)> = None;
            while self.i < self.b.len() {
                let end = find_byte(self.b, self.i, b'\n').unwrap_or(self.b.len());
                let line = self.slice(self.i, end);
                self.i = (end + 1).min(self.b.len());
                let cmp = if strip_tabs { line.trim_start_matches('\t') } else { line };
                if cmp.trim_end_matches('\r') == delim {
                    closed = true;
                    break;
                }
                if in_group.is_none() && cmp.strip_prefix(delim.as_str()).is_some_and(|rest| rest.contains(')')) {
                    in_group = Some((body.len(), end - cmp.len() + delim.len()));
                }
                body.push_str(line);
                body.push('\n');
            }
            if !closed {
                self.opaque.insert(Opaque::Unterminated);
                // In a `$( ... )` bash ends the body there (`(cat <<EOF`,
                // the text, `EOF) | sh`), and `scan_balanced` has: the
                // commands after it are not part of the body. Another
                // here-document of the line starts after the next line break.
                if let Some((len, at)) = in_group.filter(|_| self.scan_misses < MAX_SCAN_MISSES) {
                    self.scan_misses += 1;
                    body.truncate(len);
                    self.i = at;
                    self.pending = pending.by_ref().collect();
                }
            }
            let subs = if quoted { Vec::new() } else { body_substitutions(&body, self.opaque) };
            if let Some(slot) = self.heredocs.get_mut(idx) {
                *slot = Heredoc { body, subs };
            }
        }
    }

    fn single_quote(&mut self) {
        let start = self.i + 1;
        match find_byte(self.b, start, b'\'') {
            Some(end) => {
                self.lit(start, end);
                self.i = end + 1;
            }
            None => {
                self.opaque.insert(Opaque::Unterminated);
                self.lit(start, self.b.len());
                self.i = self.b.len();
            }
        }
    }

    fn double_quote(&mut self) {
        self.lit(0, 0);
        self.i += 1;
        loop {
            let Some(&c) = self.b.get(self.i) else {
                self.opaque.insert(Opaque::Unterminated);
                return;
            };
            match c {
                b'"' => {
                    self.i += 1;
                    return;
                }
                b'\\' => match self.b.get(self.i + 1) {
                    Some(b'$' | b'`' | b'"' | b'\\') => {
                        self.lit(self.i + 1, self.i + 2);
                        self.i += 2;
                    }
                    Some(b'\n') => self.i += 2,
                    _ => {
                        self.lit(self.i, self.i + 1);
                        self.i += 1;
                    }
                },
                b'$' => self.dollar(true),
                b'`' => self.backtick(),
                _ => {
                    self.lit(self.i, self.i + 1);
                    self.i += 1;
                }
            }
        }
    }

    /// `$'...'`: ANSI-C quoting. The string ends where bash's parser ends
    /// it: at the first `'` that no backslash takes, where a backslash
    /// takes the byte after it, whatever that is. Only then is the text
    /// decoded (`ansi_c_decode`), so no escape can move the end.
    /// O(length of the string).
    fn ansi_c(&mut self) {
        self.lit(0, 0);
        let start = self.i + 2;
        let mut j = start;
        let end = loop {
            match self.b.get(j) {
                None => {
                    self.opaque.insert(Opaque::Unterminated);
                    break self.b.len();
                }
                Some(b'\\') => j += 2,
                Some(b'\'') => break j,
                Some(_) => j += 1,
            }
        };
        let decoded = ansi_c_decode(self.b.get(start..end).unwrap_or_default());
        // A decoded byte >= 0x80 could split a character; `lossy` repairs it.
        self.word().bytes.extend_from_slice(&decoded);
        self.i = (end + 1).min(self.b.len());
    }

    fn dollar(&mut self, in_dq: bool) {
        let i = self.i;
        match self.b.get(i + 1).copied() {
            Some(b'(') => {
                if self.b.get(i + 2) == Some(&b'(') {
                    if let Some(end) = arithmetic_end(self.b, i + 3, &mut self.scan_misses) {
                        // Arithmetic expansion `$(( ... ))`: not a command
                        // substitution, so do not emit arithmetic operands as
                        // fake commands.
                        let inner = self.slice(i + 3, end);
                        self.raw_dynamic(i, end + 2);
                        if inner.contains("$(") || inner.contains('`') {
                            self.word().subs.push(inner.to_owned());
                        }
                        self.i = end + 2;
                        return;
                    }
                }
                let (end, ok) = scan_balanced(self.b, i + 2, St::Subst, &mut self.scan_misses);
                if !ok {
                    self.opaque.insert(Opaque::Unterminated);
                }
                let inner = self.slice(i + 2, end).to_owned();
                self.raw_dynamic(i, end + 1);
                self.word().subs.push(inner);
                self.i = (end + 1).min(self.b.len());
            }
            Some(b'{') => {
                let (end, ok) = scan_balanced(self.b, i + 2, St::Brace, &mut self.scan_misses);
                if !ok {
                    self.opaque.insert(Opaque::Unterminated);
                }
                let inner = self.slice(i + 2, end);
                // `${x:-$(cmd)}`: lex the body so the substitution is seen.
                let sub = (inner.contains("$(") || inner.contains('`')).then(|| inner.to_owned());
                self.raw_dynamic(i, end + 1);
                if let Some(sub) = sub {
                    self.word().subs.push(sub);
                }
                self.i = (end + 1).min(self.b.len());
            }
            Some(b'\'') if !in_dq => self.ansi_c(),
            Some(b'"') if !in_dq => self.i += 1,
            Some(c) if c.is_ascii_alphabetic() || c == b'_' => {
                let mut j = i + 1;
                while self.b.get(j).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                    j += 1;
                }
                self.raw_dynamic(i, j);
                self.i = j;
            }
            Some(c) if c.is_ascii_digit() || matches!(c, b'?' | b'!' | b'#' | b'$' | b'*' | b'@' | b'-') => {
                self.raw_dynamic(i, i + 2);
                self.i = i + 2;
            }
            _ => {
                let w = self.word();
                w.bytes.push(b'$');
                w.name_ok = w.assign.is_some();
                self.i += 1;
            }
        }
    }

    fn backtick(&mut self) {
        let start = self.i + 1;
        let mut j = start;
        let mut inner: Vec<u8> = Vec::new();
        let mut closed = false;
        while j < self.b.len() {
            match self.b[j] {
                b'\\' if matches!(self.b.get(j + 1), Some(b'`' | b'\\' | b'$')) => {
                    inner.push(self.b[j + 1]);
                    j += 2;
                }
                b'`' => {
                    closed = true;
                    break;
                }
                c => {
                    inner.push(c);
                    j += 1;
                }
            }
        }
        if !closed {
            self.opaque.insert(Opaque::Unterminated);
        }
        self.raw_dynamic(self.i, j + 1);
        self.word().subs.push(lossy(inner));
        self.i = (j + 1).min(self.b.len());
    }

    /// `<( ... )` / `>( ... )` at `self.i`.
    fn process_substitution(&mut self) {
        let i = self.i;
        let (end, ok) = scan_balanced(self.b, i + 2, St::Subst, &mut self.scan_misses);
        if !ok {
            self.opaque.insert(Opaque::Unterminated);
        }
        let inner = self.slice(i + 2, end).to_owned();
        self.raw_dynamic(i, end + 1);
        self.word().subs.push(inner);
        self.i = (end + 1).min(self.b.len());
    }

    fn redirect(&mut self, c: u8) {
        // A leading file descriptor number belongs to the redirection.
        let fd_only = self.w.as_ref().is_some_and(|w| !w.quoted && !w.dynamic && w.bytes.iter().all(u8::is_ascii_digit));
        if fd_only && self.redir.is_none() {
            self.w = None;
        } else {
            self.flush();
        }
        let n1 = self.b.get(self.i + 1).copied();
        let n2 = self.b.get(self.i + 2).copied();
        if n1 == Some(b'(') {
            self.process_substitution();
            return;
        }
        self.broken_array = self.in_array;
        if c == b'<' && n1 == Some(b'<') && self.i < self.arith_until {
            // A shift in `(( x = 1 << 2 ))`. The words of the arithmetic are
            // read as a command, as before, and the line is opaque, since
            // what it does is not followed.
            self.opaque.insert(Opaque::Syntax);
            self.redir = Some(Redir::Plain);
            self.i += 2;
            return;
        }
        let (kind, width) = match (c, n1, n2) {
            (b'<', Some(b'<'), Some(b'<')) => (Redir::HereString, 3),
            (b'<', Some(b'<'), Some(b'-')) => (Redir::Heredoc { strip_tabs: true }, 3),
            (b'<', Some(b'<'), _) => (Redir::Heredoc { strip_tabs: false }, 2),
            (b'<', Some(b'&'), _) => (Redir::Plain, 2),
            (b'<', Some(b'>'), _) => (Redir::ReadWrite, 2),
            (b'>', Some(b'>' | b'|'), _) => (Redir::Output, 2),
            (b'>', Some(b'&'), _) => (Redir::OutputDup, 2),
            (b'>', _, _) => (Redir::Output, 1),
            (b'<', _, _) => (Redir::Input, 1),
            _ => (Redir::Plain, 1),
        };
        self.redir = Some(kind);
        self.i += width;
    }

    fn run(&mut self) {
        while let Some(&c) = self.b.get(self.i) {
            let next = self.b.get(self.i + 1).copied();
            match c {
                b' ' | b'\t' | b'\r' => {
                    self.flush();
                    self.i += 1;
                }
                b'\n' => {
                    self.flush();
                    self.redir = None;
                    self.i += 1;
                    if !self.pending.is_empty() {
                        self.read_heredocs();
                    }
                    // After `|`, `|&`, `&&` or `||` the pipeline or list
                    // goes on past the line break (and past blank or
                    // comment lines): bash's `linebreak`.
                    if !matches!(self.toks.last(), Some(Tok::Op(Operator::Pipe | Operator::And | Operator::Or))) {
                        self.toks.push(Tok::Op(Operator::Seq));
                    }
                }
                b'\\' => {
                    let in_win_drive = self.w.as_ref().is_some_and(|w| {
                        w.bytes.len() >= 2 && w.bytes[0].is_ascii_alphabetic() && w.bytes[1] == b':'
                    });
                    match next {
                        Some(b'\n') => self.i += 2,
                        Some(n) if in_win_drive && !matches!(n, b' ' | b'\t' | b'\r' | b'\'' | b'"') => {
                            self.word().bytes.push(b'\\');
                            self.i += 1;
                        }
                        Some(_) => {
                            self.lit(self.i + 1, self.i + 2);
                            self.i += 2;
                        }
                        None => self.i += 1,
                    }
                }
                b'\'' => self.single_quote(),
                b'"' => self.double_quote(),
                b'$' => self.dollar(false),
                b'`' => self.backtick(),
                b'#' if self.w.is_none() => {
                    self.i = find_byte(self.b, self.i, b'\n').unwrap_or(self.b.len());
                }
                b'(' if self.in_array && self.w.as_ref().is_some_and(|w| w.bytes == b"=") => {
                    // zsh's `=(cmd)`: the file `cmd` prints to.
                    self.i -= 1;
                    self.process_substitution();
                }
                // Part of a pattern (`@(a|b)`, `*(#qN)`).
                b'(' if self.in_array && self.w.is_some() => {
                    self.in_pattern += 1;
                    self.lit(self.i, self.i + 1);
                    self.i += 1;
                }
                b'(' | b')' | b'|' | b'&' | b';' if self.in_pattern > 0 => {
                    match c {
                        b'(' => self.in_pattern += 1,
                        b')' => self.in_pattern -= 1,
                        _ => {}
                    }
                    self.lit(self.i, self.i + 1);
                    self.i += 1;
                }
                b';' => {
                    let width = if matches!(next, Some(b';' | b'&')) { 2 } else { 1 };
                    self.op(Operator::Seq, width);
                }
                b'&' => match next {
                    Some(b'>') => {
                        self.flush();
                        self.i += if self.b.get(self.i + 2) == Some(&b'>') { 3 } else { 2 };
                        self.redir = Some(Redir::Output);
                    }
                    Some(b'&') => self.op(Operator::And, 2),
                    _ => self.op(Operator::Background, 1),
                },
                b'|' => match next {
                    Some(b'|') => self.op(Operator::Or, 2),
                    Some(b'&') => self.op(Operator::Pipe, 2),
                    _ => self.op(Operator::Pipe, 1),
                },
                b'(' => {
                    let array = self.w.as_ref().is_some_and(|w| w.assign.is_some_and(|(_, v)| v == w.bytes.len()));
                    if array {
                        // `name=( ... )`: an array assignment, kept as one word.
                        let (end, ok) = scan_balanced(self.b, self.i + 1, St::Subst, &mut self.scan_misses);
                        if !ok {
                            self.opaque.insert(Opaque::Unterminated);
                        }
                        let subs = array_substitutions(self.slice(self.i + 1, end), self.opaque);
                        self.lit(self.i, end + 1);
                        self.word().subs.extend(subs);
                        self.i = (end + 1).min(self.b.len());
                    } else {
                        self.broken_array = self.in_array;
                        self.flush();
                        if next == Some(b'(') && self.i >= self.arith_until {
                            // `(( ... ))`, when the second parenthesis closes
                            // right before a `)`, is arithmetic (bash's test).
                            let b = self.b;
                            let parens = self.parens.get_or_insert_with(|| ParenMemo::new(b.len()));
                            match parens.close(b, self.i + 1) {
                                Ok(Some(end)) if b.get(end + 1) == Some(&b')') => self.arith_until = end + 2,
                                Ok(_) => {}
                                // The test read more than its share (no
                                // line is known that makes it: each part
                                // is read once): from here on every `<<`
                                // is read as a shift, which opens no
                                // here-document that could hide the lines
                                // after it, and makes the line opaque
                                // where one is met.
                                Err(()) => self.arith_until = b.len(),
                            }
                        }
                        self.redir = None;
                        self.toks.push(Tok::LParen);
                        self.i += 1;
                    }
                }
                b')' => {
                    self.flush();
                    self.redir = None;
                    self.toks.push(Tok::RParen);
                    self.i += 1;
                }
                b'<' | b'>' => self.redirect(c),
                _ => {
                    let w = self.word();
                    if w.assign.is_none() && w.name_ok {
                        let len = w.bytes.len();
                        if c == b'_' || c.is_ascii_alphabetic() || (c.is_ascii_digit() && len > 0) {
                            // still a name
                        } else if c == b'=' && len > 0 {
                            w.assign = Some((len, len + 1));
                        } else if c == b'+' && next == Some(b'=') && len > 0 {
                            w.assign = Some((len, len + 2));
                        } else {
                            w.name_ok = false;
                        }
                    }
                    w.bytes.push(c);
                    self.i += 1;
                }
            }
        }
        self.flush();
        if !self.pending.is_empty() {
            self.opaque.insert(Opaque::Unterminated);
        }
    }
}

// ---------------------------------------------------------------------------
// Pass 2: structure
// ---------------------------------------------------------------------------

/// Maximum number of frame-scoped shell variable assignments carried forward.
const MAX_SHELL_ENV: usize = 64;

/// What one line may spend copying carried assignments onto its commands:
/// the bytes of every name and value, plus `CARRY_ENTRY_COST` an entry, for
/// each copy. Every command carries its own copy of the assignments in
/// scope, so without a bound the work is assignments times commands.
const CARRY_BUDGET: usize = 512 * 1024;

/// The fixed charge for one carried assignment (two allocations).
const CARRY_ENTRY_COST: usize = 48;

/// The allowance of `CARRY_BUDGET` left for the line being lexed.
struct Carry {
    left: usize,
    /// What is left for the paths the line's variables name, read as
    /// the first 0.4.0 build read them (the loop variables and the environment).
    substitutions: Substitutions,
    /// The same allowance again, apart, for the paths named through what
    /// the assignments and the like bind (`ShellVars::set`) and for the
    /// files read through variables: spent apart, so that every path the
    /// first allowance finds is still found however many assignments the
    /// line has.
    set_substitutions: Substitutions,
    /// The commands listed so far, by source.
    listed: Listed,
}

impl Carry {
    fn new() -> Self {
        Carry {
            left: CARRY_BUDGET,
            substitutions: Substitutions::new(),
            set_substitutions: Substitutions::new(),
            listed: Listed::default(),
        }
    }

    /// A copy of `env` (a command's assignments, or what a shell carries:
    /// `ShellEnv`) to put on a command or hand to a nested script.
    /// Once the allowance is spent the copy is empty and the line is opaque:
    /// a rule that reads an assignment can no longer be answered.
    fn copy<E>(&mut self, env: &[E], opaque: &mut BTreeSet<Opaque>) -> Vec<(String, String)>
    where
        E: std::borrow::Borrow<(String, String)>,
    {
        if env.is_empty() {
            return Vec::new();
        }
        fn pair<E: std::borrow::Borrow<(String, String)>>(e: &E) -> &(String, String) {
            e.borrow()
        }
        let cost: usize = env.iter().map(|e| pair(e).0.len() + pair(e).1.len() + CARRY_ENTRY_COST).sum();
        if cost > self.left {
            self.left = 0;
            opaque.insert(Opaque::CarryLimit);
            return Vec::new();
        }
        self.left -= cost;
        env.iter().map(|e| pair(e).clone()).collect()
    }
}

/// One assignment a shell carries (`A=1`, `export A=1`), shared rather
/// than copied by the subshells that start from the shell.
type Carried = Rc<(String, String)>;

/// The assignments a shell carries to the commands it runs, at most
/// `MAX_SHELL_ENV` of them. Held, as `LoopVars` are, by the scope that
/// starts the shell (a frame's root or a subshell): a brace group uses
/// the list of the shell it is in, and a subshell starts with a share of
/// it. A change copies the list once if it is shared, by its pointers and
/// not by what the values hold. So an assignment or `unset` costs
/// O(`MAX_SHELL_ENV`) however deep the groups around it, and a group
/// costs nothing to open.
type ShellEnv = Rc<Vec<Carried>>;

/// Sets `name` to `value` in what the shell of the innermost scope (up to a
/// subshell) carries, as `set_env` sets it: past `MAX_SHELL_ENV` names it
/// is not kept and the line is opaque. O(`MAX_SHELL_ENV`) and the length
/// of the two, at any depth.
fn carry_in(ctxs: &mut [Ctx], name: &str, value: &str, opaque: &mut BTreeSet<Opaque>) {
    let Some(base) = ctxs.last().map(|c| c.base) else { return };
    let Some(ctx) = ctxs.get_mut(base) else { return };
    let at = ctx.carried.iter().position(|e| e.0 == name);
    if at.is_none() && ctx.carried.len() >= MAX_SHELL_ENV {
        opaque.insert(Opaque::CarryLimit);
        return;
    }
    let entry = Rc::new((name.to_owned(), value.to_owned()));
    let env = Rc::make_mut(&mut ctx.carried);
    match at.and_then(|i| env.get_mut(i)) {
        Some(slot) => *slot = entry,
        None => env.push(entry),
    }
}

/// Ends what the shell of the innermost scope carries of `names` (`unset`).
/// O(`MAX_SHELL_ENV`) times the names, at any depth.
fn uncarry_in(ctxs: &mut [Ctx], names: &[String]) {
    let Some(base) = ctxs.last().map(|c| c.base) else { return };
    let Some(ctx) = ctxs.get_mut(base) else { return };
    let gone = |e: &Carried| names.iter().any(|u| *u == e.0);
    if ctx.carried.iter().any(gone) {
        Rc::make_mut(&mut ctx.carried).retain(|e| !gone(e));
    }
}

/// Sets `name` in `env`. An assignment past `MAX_SHELL_ENV` is not kept, and
/// the line is opaque from there on.
fn set_env(env: &mut Vec<(String, String)>, name: String, value: String, opaque: &mut BTreeSet<Opaque>) {
    if let Some(pair) = env.iter_mut().find(|(k, _)| k == &name) {
        pair.1 = value;
    } else if env.len() < MAX_SHELL_ENV {
        env.push((name, value));
    } else {
        opaque.insert(Opaque::CarryLimit);
    }
}

fn merge_env(
    mut base: Vec<(String, String)>,
    overlay: Vec<(String, String)>,
    opaque: &mut BTreeSet<Opaque>,
) -> Vec<(String, String)> {
    if base.is_empty() {
        return overlay;
    }
    for (k, v) in overlay {
        set_env(&mut base, k, v, opaque);
    }
    base
}

// ---------------------------------------------------------------------------
// Variables the line binds, for the paths a command names
// ---------------------------------------------------------------------------

/// One line names at most this many paths through its variables (each is
/// judged, and looked up on disk by the hook). Past that the line is
/// opaque.
const SUBSTITUTION_PATHS: usize = 4096;
/// One line makes at most this many bytes of text for the paths its
/// variables name, where a step of the matcher for a trim (`${f%.ts}`)
/// counts as a byte: twice the longest line, so that a loop's list put
/// once into a path fits. Past that the line is opaque. What is made is
/// judged against every path rule, so this bounds that work too.
const SUBSTITUTION_BYTES: usize = 2 * MAX_COMMAND_BYTES;
/// A value names another variable this deep at most (`D=a; F=$D/x`).
const MAX_SUBSTITUTION_DEPTH: u8 = 4;
/// `${f%pattern}` is worked out for values and patterns this long at most.
const MAX_TRIM_VALUE: usize = 128;
const MAX_TRIM_PATTERN: usize = 16;
/// A variable the line assigns takes at most this many values (`G+=$f` in
/// a loop makes one for each value `G` held and each value of `$f`); past
/// that, what it holds counts as unknown. Each value made is also taken
/// from the line's second allowance (`Carry::set_substitutions`).
const MAX_ASSIGNED_VALUES: usize = 64;

/// What a loop variable may hold (`for f in a b`): the words of the list
/// as written, all of them (they are on the line). `unknown` when a word
/// is a command's output (`for f in $(ls)`). For a variable the line
/// assigns, the values `Frame::assigned_values` gives it.
#[derive(Debug, Default)]
struct Bound {
    values: Vec<String>,
    unknown: bool,
}

/// The variables a shell binds of one kind: the latest binding of each
/// name, at most `MAX_SHELL_ENV` of them.
type Bindings = Vec<(String, Rc<Bound>)>;

/// The variables of a shell that a path may name through, apart from its
/// environment: its loop variables (`for f in a b`) as the first 0.4.0 build bound
/// them, and apart from them what the assignments, `declare`, `read` and
/// their kind bind since (`set`). Kept apart so that a path is still
/// judged as the first 0.4.0 build judged it, within an allowance of its own, and as
/// these say as well.
#[derive(Clone, Debug, Default)]
struct ShellVars {
    loops: Bindings,
    set: Bindings,
}

/// Which list of `ShellVars`.
#[derive(Clone, Copy)]
enum VarList {
    Loops,
    Set,
}

impl ShellVars {
    fn list(&self, which: VarList) -> &Bindings {
        match which {
            VarList::Loops => &self.loops,
            VarList::Set => &self.set,
        }
    }

    fn list_mut(&mut self, which: VarList) -> &mut Bindings {
        match which {
            VarList::Loops => &mut self.loops,
            VarList::Set => &mut self.set,
        }
    }
}

/// The variables of a shell (`ShellVars`). Held by the scope that starts
/// the shell (a frame's root or a subshell) and shared, not copied, with
/// what starts from it (a subshell, a nested script); a change copies it
/// once if it is shared (at most twice `MAX_SHELL_ENV` entries). A brace
/// group uses those of the shell it is in.
type LoopVars = Rc<ShellVars>;

/// What is left of a line's allowance for the paths its variables name
/// (`SUBSTITUTION_PATHS`, `SUBSTITUTION_BYTES`). Once a step would take
/// more than is left the allowance is spent: nothing more is put in on the
/// line, and it is opaque (`CarryLimit`).
struct Substitutions {
    paths: usize,
    bytes: usize,
    spent: bool,
}

impl Substitutions {
    fn new() -> Substitutions {
        Substitutions { paths: SUBSTITUTION_PATHS, bytes: SUBSTITUTION_BYTES, spent: false }
    }

    /// Takes `paths` paths and `bytes` bytes, or spends the allowance and
    /// returns false when that is more than is left.
    fn take(&mut self, paths: usize, bytes: usize, opaque: &mut BTreeSet<Opaque>) -> bool {
        if self.spent || paths > self.paths || bytes > self.bytes {
            self.spend(opaque);
            return false;
        }
        self.paths -= paths;
        self.bytes -= bytes;
        true
    }

    fn spend(&mut self, opaque: &mut BTreeSet<Opaque>) {
        self.spent = true;
        self.paths = 0;
        self.bytes = 0;
        opaque.insert(Opaque::CarryLimit);
    }
}

/// Binds `name` to `bound` in list `which` of the shell of the innermost
/// scope (up to a subshell), as an assignment is: O(`MAX_SHELL_ENV`),
/// however deep the brace groups around it.
fn bind_in(ctxs: &mut [Ctx], which: VarList, name: &str, bound: &Rc<Bound>, opaque: &mut BTreeSet<Opaque>) {
    let Some(base) = ctxs.last().map(|c| c.base) else { return };
    let Some(ctx) = ctxs.get_mut(base) else { return };
    let list = Rc::make_mut(&mut ctx.loop_vars).list_mut(which);
    if let Some(slot) = list.iter_mut().find(|(k, _)| k == name) {
        slot.1 = Rc::clone(bound);
    } else if list.len() < MAX_SHELL_ENV {
        list.push((name.to_owned(), Rc::clone(bound)));
    } else {
        opaque.insert(Opaque::CarryLimit);
    }
}

/// Ends the binding of `name` in list `which`, as `bind_in` made it.
/// O(`MAX_SHELL_ENV`).
fn unbind_in(ctxs: &mut [Ctx], which: VarList, name: &str) {
    let Some(base) = ctxs.last().map(|c| c.base) else { return };
    let Some(ctx) = ctxs.get_mut(base) else { return };
    if ctx.loop_vars.list(which).iter().any(|(k, _)| k == name) {
        Rc::make_mut(&mut ctx.loop_vars).list_mut(which).retain(|(k, _)| k != name);
    }
}

/// A loop binds `name` to `bound`: what an assignment set it to before is
/// over.
fn bind_loop_var(ctxs: &mut [Ctx], name: &str, bound: &Rc<Bound>, opaque: &mut BTreeSet<Opaque>) {
    bind_in(ctxs, VarList::Loops, name, bound, opaque);
    unbind_in(ctxs, VarList::Set, name);
}

/// An assignment (or `unset`) of `name` ends the loop's binding of it.
fn unbind_loop_var(ctxs: &mut [Ctx], name: &str) {
    unbind_in(ctxs, VarList::Loops, name);
}

/// The variables a path may name: what the assignments and the like bind,
/// the loop variables of the shell, then its environment.
struct Vars<'a> {
    /// What the assignments and the like bind (`ShellVars::set`), looked
    /// at first; empty to read the line as the first 0.4.0 build read it.
    set: &'a [(String, Rc<Bound>)],
    loops: &'a [(String, Rc<Bound>)],
    /// What the shell carries (`ShellEnv`).
    env: &'a [Carried],
}

impl<'a> Vars<'a> {
    fn is_empty(&self) -> bool {
        self.set.is_empty() && self.loops.is_empty() && self.env.is_empty()
    }

    /// The values `name` may hold and whether there may be others, or
    /// `None` when the line does not bind it: from `set`, else `loops`,
    /// else `env`. O(1) past the lookup: the values are not copied.
    fn get(&self, name: &str) -> Option<(&'a [String], bool)> {
        if let Some((_, bound)) = self.set.iter().chain(self.loops).find(|(k, _)| k == name) {
            return Some((&bound.values, bound.unknown));
        }
        let entry: &'a Carried = self.env.iter().find(|e| e.0 == name)?;
        let value: &'a String = &entry.1;
        if is_temp_path(value) {
            // Somewhere under the temporary directory, as a path the line
            // does not name.
            Some((&[], false))
        } else if value.contains("$(") || value.contains('`') {
            // A command's output is not on the line.
            Some((&[], true))
        } else {
            Some((std::slice::from_ref(value), false))
        }
    }
}

/// `$(mktemp)` and `$(mktemp -d)`: a new path in the temporary directory
/// (with no template, which could name a directory of the repository).
fn is_temp_path(value: &str) -> bool {
    let inner = value
        .strip_prefix("$(")
        .and_then(|v| v.strip_suffix(')'))
        .or_else(|| value.strip_prefix('`').and_then(|v| v.strip_suffix('`')));
    let mut words = inner.unwrap_or("").split_ascii_whitespace();
    words.next() == Some("mktemp")
        && words.all(|w| matches!(w, "-d" | "-q" | "-u" | "-dq" | "-qd" | "--directory" | "--quiet" | "--dry-run"))
}

/// A variable named in a path: `$name`, `${name}` or `${name<op>}`, at
/// `start..end` of the text.
struct VarRef<'s> {
    start: usize,
    end: usize,
    name: &'s str,
    op: &'s str,
}

/// The variable named at `at` (a `$`) of `s`, if one is.
fn var_ref(s: &str, at: usize) -> Option<VarRef<'_>> {
    let b = s.as_bytes();
    let ident = |from: usize| {
        let mut j = from;
        if b.get(j).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') {
            while b.get(j).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                j += 1;
            }
        }
        j
    };
    if b.get(at + 1) == Some(&b'{') {
        let close = find_byte(b, at + 2, b'}')?;
        let name_end = ident(at + 2);
        if name_end == at + 2 || name_end > close {
            return None;
        }
        return Some(VarRef { start: at, end: close + 1, name: s.get(at + 2..name_end)?, op: s.get(name_end..close)? });
    }
    let name_end = ident(at + 1);
    (name_end > at + 1).then(|| VarRef { start: at, end: name_end, name: &s[at + 1..name_end], op: "" })
}

/// `p` matches all of `s`: `*` any run of bytes, `?` one byte. `steps`
/// counts the steps taken; past `limit`, `None`.
fn glob_match(p: &[u8], s: &[u8], steps: &mut usize, limit: usize) -> Option<bool> {
    let (mut pi, mut si) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        *steps += 1;
        if *steps > limit {
            return None;
        }
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, si));
            pi += 1;
        } else if let Some((sp, ss)) = star {
            pi = sp + 1;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return Some(false);
        }
    }
    while p.get(pi) == Some(&b'*') {
        pi += 1;
    }
    Some(pi == p.len())
}

/// What `apply_op` made of a value.
enum Applied {
    /// The value, and the work it took (cut points tried and steps of the
    /// matcher).
    Value(String, usize),
    /// An operation not worked out here.
    Unknown,
    /// It would take more work than was allowed.
    TooCostly,
}

/// `value` as `${name<op>}` gives it: as is, or with `%`, `%%`, `#` or
/// `##` trimming it. `Unknown` for another operation, or one too long to
/// work out here; `TooCostly` when the trim would take more than `limit`
/// steps (cut points tried plus steps of the matcher, at most about
/// `MAX_TRIM_VALUE` squared times `MAX_TRIM_PATTERN`).
fn apply_op(value: &str, op: &str, limit: usize) -> Applied {
    if op.is_empty() {
        return Applied::Value(value.to_owned(), 0);
    }
    let (longest, suffix, pattern) = if let Some(p) = op.strip_prefix("%%") {
        (true, true, p)
    } else if let Some(p) = op.strip_prefix('%') {
        (false, true, p)
    } else if let Some(p) = op.strip_prefix("##") {
        (true, false, p)
    } else if let Some(p) = op.strip_prefix('#') {
        (false, false, p)
    } else {
        return Applied::Unknown;
    };
    if value.len() > MAX_TRIM_VALUE
        || pattern.len() > MAX_TRIM_PATTERN
        || pattern.contains(['$', '`', '\'', '"', '\\', '[', '('])
    {
        return Applied::Unknown;
    }
    let p = pattern.as_bytes();
    let b = value.as_bytes();
    // Cut points from the shortest match to the longest.
    let mut cuts: Vec<usize> = (0..=b.len()).filter(|&k| value.is_char_boundary(k)).collect();
    if suffix {
        cuts.reverse();
    }
    if longest {
        cuts.reverse();
    }
    let mut steps = 0;
    let mut cut = None;
    for k in cuts {
        steps += 1;
        let part = if suffix { &b[k..] } else { &b[..k] };
        match glob_match(p, part, &mut steps, limit) {
            None => return Applied::TooCostly,
            Some(true) => {
                cut = Some(k);
                break;
            }
            Some(false) => {}
        }
    }
    if steps > limit {
        return Applied::TooCostly;
    }
    let trimmed = match cut {
        None => value.to_owned(),
        Some(k) if suffix => value[..k].to_owned(),
        Some(k) => value[k..].to_owned(),
    };
    Applied::Value(trimmed, steps)
}

/// The paths `text` names once the variables the line binds are put in
/// (`$f` after `for f in a b`, `$F` after `F=.env`): one for each value
/// of each such variable, also split at blanks where a value holds any.
/// The text as typed is not among them. A variable whose values the line
/// does not spell out makes the line opaque.
///
/// Each text made, whole or with some of its variables put in, is taken
/// from `left` before it is made, by its length, and so is the work of a
/// trim: the cost of all calls on a line is O(`SUBSTITUTION_BYTES`) on top
/// of reading `text`. Once `left` is spent nothing more is made, and only
/// a variable `text` names whose values are not known is still looked for
/// (`names_unknown`), so the line says why it is opaque as before.
fn bound_paths(text: &str, vars: &Vars<'_>, left: &mut Substitutions, opaque: &mut BTreeSet<Opaque>) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    if vars.is_empty() || !text.contains('$') {
        return found;
    }
    if left.spent {
        if names_unknown(text, vars) {
            opaque.insert(Opaque::DynamicTarget);
        }
        return found;
    }
    // (text, where to look on from, how many values were put in, a value
    // had a blank in it)
    let mut work: Vec<(String, usize, u8, bool)> = vec![(text.to_owned(), 0, 0, false)];
    while let Some((s, mut at, depth, blank)) = work.pop() {
        let mut hit = None;
        while let Some(p) = find_byte(s.as_bytes(), at, b'$') {
            match var_ref(&s, p) {
                Some(r) => match vars.get(r.name) {
                    Some(values) => {
                        hit = Some((r.start, r.end, r.op.to_owned(), values));
                        break;
                    }
                    None => at = r.end,
                },
                None => at = p + 1,
            }
        }
        let Some((start, end, op, (values, unknown))) = hit else {
            if s != text {
                if blank {
                    found.extend(s.split_ascii_whitespace().filter(|w| *w != s).map(str::to_owned));
                }
                found.push(s);
            }
            continue;
        };
        if unknown {
            opaque.insert(Opaque::DynamicTarget);
        }
        if depth >= MAX_SUBSTITUTION_DEPTH {
            opaque.insert(Opaque::TooDeep);
            work.push((s, end, depth, blank));
            continue;
        }
        let mut put = false;
        for value in values {
            let value: Cow<'_, str> = if op.is_empty() {
                Cow::Borrowed(value.as_str())
            } else {
                match apply_op(value, &op, left.bytes) {
                    Applied::Value(trimmed, cost) if left.take(0, cost, opaque) => Cow::Owned(trimmed),
                    Applied::Value(..) => break,
                    Applied::Unknown => {
                        opaque.insert(Opaque::DynamicTarget);
                        break;
                    }
                    Applied::TooCostly => {
                        left.spend(opaque);
                        break;
                    }
                }
            };
            if !left.take(1, start + value.len() + (s.len() - end), opaque) {
                break;
            }
            let blank = blank || value.contains(|c: char| c.is_ascii_whitespace());
            let next = format!("{}{value}{}", &s[..start], &s[end..]);
            // Look again from the value on: it may name a variable too.
            work.push((next, start, depth + 1, blank));
            put = true;
        }
        if !put {
            work.push((s, end, depth, blank));
        }
    }
    found
}

/// `text` names a variable the line binds to what it does not spell out
/// (`for f in $(ls)`, `read f`). O(length of `text`) and a lookup for each
/// variable it names; nothing is made.
fn names_unknown(text: &str, vars: &Vars<'_>) -> bool {
    let mut at = 0;
    while let Some(p) = find_byte(text.as_bytes(), at, b'$') {
        match var_ref(text, p) {
            Some(r) if vars.get(r.name).is_some_and(|(_, unknown)| unknown) => return true,
            Some(r) => at = r.end,
            None => at = p + 1,
        }
    }
    false
}

/// Adds to `list` the paths its entries `from..to` name through the
/// variables the line binds, unless `ignored`.
fn add_bound_paths(
    list: &mut Vec<String>,
    (from, to): (usize, usize),
    vars: &Vars<'_>,
    left: &mut Substitutions,
    opaque: &mut BTreeSet<Opaque>,
    ignored: fn(&str) -> bool,
) {
    if vars.is_empty() {
        return;
    }
    for i in from..to.min(list.len()) {
        if !list[i].contains('$') {
            continue;
        }
        // How many there are is bounded by `left`.
        let paths = bound_paths(&list[i], vars, left, opaque);
        for path in paths {
            if ignored(&path) {
                continue;
            }
            if list.len() >= RESOLVED_TARGETS {
                opaque.insert(Opaque::CarryLimit);
            }
            push_path(list, path);
        }
    }
}

/// The words of `for NAME [in WORD ...]` (or `select`) read so far.
struct ForHeader {
    stage: ForStage,
    name: Option<String>,
    bound: Bound,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ForStage {
    /// Right after `for`.
    Name,
    /// After the name: `in`, or `do` with no list.
    AfterName,
    /// After `in`: the words the variable takes.
    List,
}

impl ForHeader {
    fn new() -> ForHeader {
        ForHeader { stage: ForStage::Name, name: None, bound: Bound::default() }
    }

    /// One more word of the list. `from_command` when it holds a command
    /// substitution.
    fn add(&mut self, w: &Word, from_command: bool) {
        if from_command || w.text.contains("$(") || w.text.contains('`') {
            self.bound.unknown = true;
        } else {
            self.bound.values.push(w.text.clone());
        }
    }
}

struct Nested {
    script: String,
    depth: u8,
    force_masked: bool,
    /// The script itself runs conditionally (`true || sh -c '...'`).
    conditional: bool,
    /// Initial `pipefail` state (e.g. `bash -o pipefail -c '...'`).
    pipefail: bool,
    /// Environment carried into the nested shell invocation.
    shell_env: Vec<(String, String)>,
    /// Where the nested script starts, when a `cd` came before it.
    dirs: Option<Box<DirState>>,
    /// The script runs in the shell that starts it (`eval`), so a `cd` in
    /// it moves that shell.
    same_shell: bool,
    /// The loop variables in scope where the script starts.
    loop_vars: LoopVars,
    /// A second reading of text the line holds (`Source::Reading`).
    reading: bool,
}

/// Where a listed command comes from, for `MAX_COMMANDS`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    /// A simple command of the line itself (the first command of it).
    Line,
    /// A command a launcher runs (`env npm i`), or one of a script the
    /// line spells out (`sh -c '...'`, `$( ... )`, `eval`).
    Nested,
    /// A command of a second reading of text the line holds: a fixed text
    /// piped into a shell, the substitutions of a here-document body or of
    /// a loop's list, the script `watch` or `script` may run instead.
    Reading,
}

/// How many commands of each `Source` are listed.
#[derive(Default)]
struct Listed {
    counts: [usize; 3],
}

impl Listed {
    fn full(&self, source: Source) -> bool {
        self.counts[source as usize] >= MAX_COMMANDS
    }

    /// Counts one more command of `source`, or returns false (and the
    /// line is opaque) when that source is full.
    fn add(&mut self, source: Source, opaque: &mut BTreeSet<Opaque>) -> bool {
        if self.full(source) {
            opaque.insert(Opaque::TooMany);
            return false;
        }
        self.counts[source as usize] += 1;
        true
    }
}

/// One place the shell may be: a directory relative to where the line
/// starts (`""` is that place; an absolute one is kept as written), or
/// `None` where the line does not say. Shared, not copied, by the groups
/// that start there.
type Place = Option<Rc<str>>;

/// A line is followed through this many places at once. Past that, where
/// the shell is counts as unknown.
const MAX_PLACES: usize = 4;
/// A directory longer than this counts as unknown.
const MAX_PLACE_BYTES: usize = 1024;
/// `pushd` is followed this deep.
const MAX_DIR_STACK: usize = 8;

fn add_place(set: &mut Vec<Place>, place: Place) {
    if set.contains(&place) {
        return;
    }
    if set.len() >= MAX_PLACES {
        set.clear();
        set.push(None);
        return;
    }
    set.push(place);
}

/// Where a `cd` goes.
enum Move {
    To(String),
    /// `cd "$DIR"`, `cd -`, `cd ~`, `cd` on its own.
    Unknown,
}

impl Move {
    fn from(&self, place: &Place) -> Place {
        match (self, place) {
            (Move::Unknown, _) => None,
            (Move::To(dir), _) if dir.starts_with('/') => Some(Rc::from(dir.as_str())),
            (Move::To(_), None) => None,
            (Move::To(dir), Some(base)) => {
                // Put in front, and nothing tidied: `a/..` may be a link,
                // and what resolves the path reads it both ways.
                let joined =
                    if base.is_empty() { dir.clone() } else { format!("{}/{dir}", base.trim_end_matches('/')) };
                (joined.len() <= MAX_PLACE_BYTES).then(|| Rc::from(joined))
            }
        }
    }
}

/// A command that moves the shell.
enum DirCommand {
    Cd(Move),
    Pushd(Move),
    Popd,
    /// `eval` of text the line does not spell out, which may hold a `cd`.
    Eval,
}

/// The directories one shell scope may be in. A scope has one only once a
/// `cd` was seen: a line without one pays nothing for this.
///
/// A `cd` is taken to have worked for the commands joined to it by `&&`,
/// which do not run otherwise. Past the end of that list (`;`, a newline,
/// `||`, `&`) it may have failed and left the shell where it was, so both
/// places count from there on: `cd nowhere; rm migrations/001.sql` removes
/// the file of the starting directory.
#[derive(Clone)]
struct DirState {
    /// Where the shell is now: one of these.
    at: Vec<Place>,
    /// Where it is instead if a `cd` of the current and-or list failed.
    failed: Vec<Place>,
    /// `at` as it was before a `||` put `failed` back: what holds again if
    /// the command after the `||` leaves (`cd x || exit 1`).
    before_or: Option<Vec<Place>>,
    /// Where `popd` returns to: shared with the groups inside, which copy
    /// it, by its at most `MAX_DIR_STACK` entries, only to change it.
    stack: Rc<Vec<Vec<Place>>>,
}

impl DirState {
    fn starting_at(at: Vec<Place>) -> DirState {
        DirState { at, failed: Vec::new(), before_or: None, stack: Rc::default() }
    }

    fn start() -> DirState {
        DirState::starting_at(vec![Some(Rc::from(""))])
    }

    /// A `cd`. `sure` when what follows in the and-or list runs only if it
    /// worked.
    fn go(&mut self, to: &Move, sure: bool) {
        let mut new = Vec::new();
        for place in &self.at {
            add_place(&mut new, to.from(place));
        }
        if sure {
            for place in std::mem::replace(&mut self.at, new) {
                add_place(&mut self.failed, place);
            }
        } else {
            for place in new {
                add_place(&mut self.at, place);
            }
        }
    }

    /// The and-or list is over: a `cd` in it may have failed.
    fn list_ends(&mut self) {
        for place in std::mem::take(&mut self.failed) {
            add_place(&mut self.at, place);
        }
    }

    /// `SimpleCommand::dirs` and `dir_unknown` for a command run here.
    fn places(&self) -> (Vec<String>, bool) {
        let unknown = self.at.iter().any(Option::is_none);
        let mut dirs: Vec<String> = self.at.iter().flatten().map(|p| p.to_string()).collect();
        // Where the line does not say, the starting directory is as good
        // a guess as any, and it is what was read before `cd` was followed.
        if unknown && !dirs.iter().any(String::is_empty) {
            dirs.insert(0, String::new());
        }
        if dirs.len() == 1 && dirs[0].is_empty() {
            dirs.clear();
        }
        (dirs, unknown)
    }
}

/// The command of `words` that moves the shell, if it is one: `cd`,
/// `pushd`, `popd`, also behind `builtin` or `command`. `env cd` and
/// `sudo cd` move another process and are none.
fn dir_command(words: &[Word]) -> Option<DirCommand> {
    let first = words.first()?;
    let mut at = 0;
    if !first.dynamic && matches!(first.text.as_str(), "builtin" | "command") {
        at = 1;
    }
    let name = words.get(at).filter(|w| !w.dynamic)?.text.as_str();
    let rest = &words[at + 1..];
    match name {
        "cd" | "chdir" => Some(DirCommand::Cd(cd_operand(rest))),
        "pushd" => Some(DirCommand::Pushd(cd_operand(rest))),
        "popd" => Some(DirCommand::Popd),
        // Text that is written out is read as a script, and a `cd` in it
        // is followed from there. Text that is not may hold one.
        "eval" => rest.iter().any(|w| w.dynamic).then_some(DirCommand::Eval),
        _ if ["set-location", "push-location", "pop-location"].iter().any(|c| name.eq_ignore_ascii_case(c)) => {
            Some(DirCommand::Cd(Move::Unknown))
        }
        _ => None,
    }
}

/// Where `cd <rest>` goes: its one operand, when that is a plain path.
fn cd_operand(rest: &[Word]) -> Move {
    let mut operand: Option<&Word> = None;
    let mut options = true;
    for w in rest {
        if options && w.text == "--" {
            options = false;
            continue;
        }
        if options && matches!(w.text.as_str(), "-L" | "-P" | "-e" | "-@") {
            continue;
        }
        if operand.is_some() {
            return Move::Unknown;
        }
        operand = Some(w);
    }
    let Some(w) = operand else { return Move::Unknown };
    move_to(&w.text, w.dynamic)
}

/// Where a directory as written goes: there, when it is a plain path.
fn move_to(text: &str, dynamic: bool) -> Move {
    let plain = !dynamic
        && !text.is_empty()
        && text.len() <= MAX_PLACE_BYTES
        && !text.starts_with(['-', '+', '~'])
        && !text.contains(['*', '?', '[', '{', '\\', ':']);
    if plain {
        Move::To(text.to_owned())
    } else {
        Move::Unknown
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    Root,
    Paren,
    Brace,
}

/// One list context: the frame root, a `( ... )` or a `{ ...; }`.
/// All indexes are positions in the output list.
struct Ctx {
    kind: Group,
    depth: u8,
    /// Start of the current and-or list.
    list_start: usize,
    /// Start of the current pipeline and of its latest member.
    pipe_start: usize,
    member_start: usize,
    members: u32,
    negated: bool,
    /// Set by `;`: everything before this index becomes masked as soon as
    /// another command begins.
    seq_mark: Option<usize>,
    masked_upto: usize,
    /// The commands of the latest simple command (for `operator_after`).
    last: (usize, usize),
    /// `set -o pipefail` is in effect: a failing pipeline member fails the
    /// pipeline, so non-last members are not masked. Set on the innermost
    /// scope; a brace group hands it to the scope around it as it closes.
    pipefail: bool,
    /// Bare `VAR=value` assignments (and `export VAR=value`) carried forward
    /// to subsequent commands in the shell this scope starts (`ShellEnv`):
    /// kept only by a frame's root and a subshell, as `loop_vars` are.
    carried: ShellEnv,
    /// Every command of this context may not run at all (the group is on
    /// the right of `||`, or is a function body).
    conditional: bool,
    /// The current pipeline is on the right of `||`.
    after_or: bool,
    /// Set by `||`: the commands in this range become masked unless the
    /// next command is `exit N` / `return N` with a non-zero status
    /// (`pnpm test || exit 1` keeps the failure).
    or_mark: Option<(usize, usize)>,
    /// Where this scope may be, once a `cd` was seen.
    dirs: Option<Box<DirState>>,
    /// The loop variables of the shell this scope starts (`for f in a
    /// b`): kept only by a frame's root and a subshell.
    loop_vars: LoopVars,
    /// Where in the frame's stack the scope is that holds the loop
    /// variables of this one: itself for a root or a subshell, else the
    /// innermost one around it.
    base: usize,
    /// The text the latest simple command writes into the pipe after it,
    /// when that text is fixed (`echo 'x' | sh`), with its member number.
    piped_text: Option<(u32, String)>,
    /// The same for a patch (`printf '%s' '*** Begin Patch ...' |
    /// apply_patch`), read as `patch_output` reads it.
    piped_patch: Option<(u32, String)>,
    /// The group reads a pipe (`echo 'x' | (sh)`: it is a later member of
    /// a pipeline, or the first member of one in a group that reads a
    /// pipe). A command that starts a pipeline in the group reads that
    /// pipe.
    stdin_pipe: Option<PipeText>,
    /// What came before is one simple command and then `;`, so that `$?` is
    /// its status (`SimpleCommand::echoes_status`).
    status_is_last: bool,
}

/// The text `echo` or `printf` writes, or the here-document or here-string
/// `cat` reads, when it holds a line of a patch in Codex's format (one with
/// `*** ` in it): what `apply_patch` reads after it in a pipe. Read
/// loosely, each word on a line of its own and `\n` as a line break, so
/// that every file the patch may name is found. O(the words) for those
/// three programs before a pipe; nothing for any other command.
fn patch_output(cur: &Cur) -> Option<String> {
    let (first, rest) = cur.words.split_first()?;
    let text = match first.text.as_str() {
        "echo" | "printf" => rest.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join("\n").replace("\\n", "\n"),
        "cat" if rest.is_empty() => cur.stdin_script.clone()?,
        _ => return None,
    };
    text.contains("*** ").then_some(text)
}

/// The fixed text written into a pipe that a group reads, while it is
/// known and no shell in the group has read it. Shared by the groups
/// inside, so it is not copied: the first shell to read the pipe takes it
/// (and reads it to its end, so a later one reads nothing).
type PipeText = Rc<RefCell<Option<String>>>;

/// What a simple command writes to its standard output, for the few forms
/// where that text is fixed and known exactly: `echo` with words that hold
/// no option, backslash or anything the shell expands, `printf` with one
/// such format whose only escape is `\n`, and `cat` reading only a
/// here-document or here-string. Anything else gives `None`.
fn fixed_output(cur: &Cur) -> Option<String> {
    let (first, rest) = cur.words.split_first()?;
    if !first.plain() {
        return None;
    }
    let fixed = |w: &Word, text: &str| {
        !w.dynamic && !text.starts_with('-') && !text.bytes().any(|b| matches!(b, b'\\' | b'*' | b'?' | b'[' | b'{' | b'~'))
    };
    match first.text.as_str() {
        "echo" if cur.redirects == 0 && !rest.is_empty() && rest.iter().all(|w| fixed(w, &w.text)) => {
            let mut text = rest.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ");
            text.push('\n');
            Some(text)
        }
        "printf" if cur.redirects == 0 => match rest {
            [format] => {
                let text = format.text.replace("\\n", "\n");
                (fixed(format, &text) && !text.contains('%')).then_some(text)
            }
            _ => None,
        },
        "cat" if cur.redirects == 1 && rest.is_empty() => cur.stdin_script.clone(),
        _ => None,
    }
}

/// `exit`, `exit 1`, `return 2`: leaves with a failure status.
fn exits_nonzero(cmd: &SimpleCommand) -> bool {
    matches!(cmd.program.as_str(), "exit" | "return")
        && match cmd.args.first() {
            None => true,
            Some(code) => cmd.args.len() == 1 && code.parse::<u32>().is_ok_and(|n| n != 0),
        }
}

impl Ctx {
    fn new(kind: Group, depth: u8, at: usize) -> Ctx {
        Ctx {
            kind,
            depth,
            list_start: at,
            pipe_start: at,
            member_start: at,
            members: 0,
            negated: false,
            seq_mark: None,
            masked_upto: at,
            last: (at, at),
            pipefail: false,
            carried: ShellEnv::default(),
            conditional: false,
            after_or: false,
            or_mark: None,
            dirs: None,
            loop_vars: LoopVars::default(),
            base: 0,
            piped_text: None,
            piped_patch: None,
            stdin_pipe: None,
            status_is_last: false,
        }
    }

    /// Applies a pending `||` mask (what follows is not a plain `exit N`).
    fn flush_or(&mut self, out: &mut [SimpleCommand]) {
        if let Some((from, to)) = self.or_mark.take() {
            mask(out, from, to);
        }
    }

    fn begin_member(&mut self, out: &mut [SimpleCommand]) {
        let len = out.len();
        if let Some(end) = self.seq_mark.take() {
            mask(out, self.masked_upto, end);
            self.masked_upto = self.masked_upto.max(end);
        }
        if self.members == 0 {
            self.pipe_start = len;
        }
        self.member_start = len;
        self.members += 1;
    }

    fn end_pipeline(&mut self, out: &mut [SimpleCommand]) {
        let len = out.len();
        if self.members > 1 {
            for c in out.iter_mut().take(len).skip(self.pipe_start) {
                c.piped = true;
            }
            if !self.pipefail {
                mask(out, self.pipe_start, self.member_start);
            }
        }
        if self.negated && self.members > 0 {
            mask(out, self.pipe_start, len);
        }
        self.members = 0;
        self.negated = false;
        self.piped_text = None;
        self.piped_patch = None;
    }

    fn operator(&mut self, op: Operator, out: &mut [SimpleCommand]) {
        let len = out.len();
        // A second `;` or line break in a row changes nothing.
        if op != Operator::Seq || self.members > 0 {
            let last = out.get(self.last.0..self.last.1.min(len)).unwrap_or_default();
            self.status_is_last = op == Operator::Seq && self.members == 1 && !self.negated && passes_its_status_on(last);
        }
        for c in out.iter_mut().take(self.last.1.min(len)).skip(self.last.0) {
            if c.operator_after.is_none() && !(c.depth > self.depth && c.status_masked) {
                c.operator_after = Some(op);
            }
        }
        self.last = (len, len);
        self.flush_or(out);
        match op {
            Operator::Pipe => {}
            Operator::And => {
                self.end_pipeline(out);
                self.after_or = false;
            }
            Operator::Or => {
                self.end_pipeline(out);
                self.or_mark = Some((self.list_start, len));
                self.after_or = true;
                if let Some(dirs) = self.dirs.as_deref_mut() {
                    dirs.before_or = (!dirs.failed.is_empty()).then(|| dirs.at.clone());
                    dirs.list_ends();
                }
            }
            Operator::Seq => {
                self.end_pipeline(out);
                self.seq_mark = Some(len);
                self.list_start = len;
                self.after_or = false;
                if let Some(dirs) = self.dirs.as_deref_mut() {
                    dirs.list_ends();
                }
            }
            Operator::Background => {
                self.end_pipeline(out);
                mask(out, self.list_start, len);
                self.list_start = len;
                self.after_or = false;
                if let Some(dirs) = self.dirs.as_deref_mut() {
                    dirs.list_ends();
                }
            }
        }
    }
}

/// True when the status of the simple command that was listed as `commands`
/// is that of the last of them: it is the command itself, or launchers that
/// wait for what they start and end with its status.
fn passes_its_status_on(commands: &[SimpleCommand]) -> bool {
    let Some((_, launchers)) = commands.split_last() else { return false };
    launchers
        .iter()
        .all(|c| matches!(c.program.as_str(), "command" | "env" | "ionice" | "nice" | "nohup" | "stdbuf" | "time" | "timeout"))
}

/// `echo "exit=$?"`, with nothing that takes its text elsewhere.
fn echoes_a_status(cur: &Cur) -> bool {
    let Some((first, rest)) = cur.words.split_first() else { return false };
    first.plain() && first.text == "echo" && cur.redirects == 0 && cur.env.is_empty() && rest.iter().any(|w| w.text.contains("$?"))
}

fn mask(out: &mut [SimpleCommand], from: usize, to: usize) {
    let to = to.min(out.len());
    for c in out.iter_mut().take(to).skip(from) {
        c.status_masked = true;
    }
}

/// The simple command being collected.
#[derive(Default)]
struct Cur {
    started: bool,
    env: Vec<(String, String)>,
    /// For each of `env`: it was written `NAME+=value`.
    env_appends: Vec<bool>,
    words: Vec<Word>,
    subs: Vec<String>,
    /// The substitutions of its here-document bodies.
    reading_subs: Vec<String>,
    /// Output redirection target paths attached to this simple command.
    write_targets: Vec<String>,
    /// Input redirection source paths (`< file`) attached to it.
    input_files: Vec<String>,
    /// Here-document body or here-string text.
    stdin_script: Option<String>,
    /// Redirections of any kind seen for it (`>&2` included).
    redirects: u32,
}

impl Cur {
    /// Inside `[[ ... ]]`, where `&&`, `||` and parentheses are not
    /// operators, and `<` and `>` compare strings.
    fn in_test(&self) -> bool {
        self.words.first().is_some_and(|w| w.plain() && w.text == "[[") && !self.words.iter().any(|w| w.text == "]]")
    }
}

/// One script being walked: the command line, an `sh -c` script, a
/// substitution body.
struct Frame {
    toks: Vec<Tok>,
    heredocs: Vec<Heredoc>,
    pos: usize,
    ctxs: Vec<Ctx>,
    cur: Cur,
    /// Dropping the words of `for x in ...` / `case x in` / `function f`.
    swallow: bool,
    /// The header of the `for` or `select` loop being swallowed.
    for_header: Option<ForHeader>,
    /// Command substitutions in swallowed words (`for f in $(ls)`, `case
    /// $(x) in`): they run, and are walked before the frame goes on.
    swallowed_subs: Vec<String>,
    /// The last token closed a group or a loop (`)`, `}`, `done`, `fi`,
    /// `esac`), so a redirect right here belongs to that group.
    after_group: bool,
    start: usize,
    force_masked: bool,
    /// The whole script may not run (its launcher was conditional).
    conditional: bool,
    /// Open `if` / `while` / `until` / `for` / `case` constructs: commands
    /// inside may run zero times, or their status is only tested.
    compound: u32,
    /// The next `{ ...; }` is a function body.
    fn_pending: bool,
    /// Extend `top.last` to `out.len()` when resuming after a script wrapper's
    /// nested frame (`sh -c '...' | tail`), so the trailing operator propagates
    /// to the inner command.
    extend_last: bool,
    /// An `eval` script: where it leaves the shell is where the script
    /// that started it goes on.
    same_shell: bool,
    /// Where the script left its shell, once it is finished.
    left_at: Option<Vec<Place>>,
    /// Where its commands come from (`Source::Line` for the line itself;
    /// a launcher's command in it is `Source::Nested`).
    source: Source,
    /// It has been stepped: `start` and its root scope are where its
    /// commands begin.
    begun: bool,
}

impl Frame {
    #[allow(clippy::too_many_arguments)]
    fn new(
        script: &str,
        depth: u8,
        force_masked: bool,
        conditional: bool,
        pipefail: bool,
        shell_env: Vec<(String, String)>,
        dirs: Option<Box<DirState>>,
        start: usize,
        opaque: &mut BTreeSet<Opaque>,
    ) -> Frame {
        let (toks, heredocs) = tokenize(script, opaque);
        let mut root = Ctx::new(Group::Root, depth, start);
        root.conditional = conditional;
        root.pipefail = pipefail;
        root.carried = Rc::new(shell_env.into_iter().map(Rc::new).collect());
        root.dirs = dirs;
        Frame {
            toks,
            heredocs,
            pos: 0,
            ctxs: vec![root],
            cur: Cur::default(),
            swallow: false,
            for_header: None,
            swallowed_subs: Vec::new(),
            after_group: false,
            start,
            force_masked,
            conditional,
            compound: 0,
            fn_pending: false,
            extend_last: false,
            same_shell: false,
            left_at: None,
            source: Source::Line,
            begun: false,
        }
    }

    /// Puts where the frame's commands begin at `at`, when it is first
    /// stepped. Scripts started by one command are made together, and
    /// each begins after the commands of those walked before it: a masked
    /// script masks its own commands, not theirs, so a command with many
    /// substitutions costs O(commands), not O(commands²).
    fn rebase(&mut self, at: usize) {
        self.begun = true;
        self.start = at;
        if let [root] = self.ctxs.as_mut_slice() {
            root.list_start = at;
            root.pipe_start = at;
            root.member_start = at;
            root.masked_upto = at;
            root.last = (at, at);
        }
    }

    /// The variables of the shell the frame is in (`ShellVars`), held by
    /// its base scope.
    fn shell_vars(&self) -> Option<&ShellVars> {
        self.base_ctx().map(|c| &*c.loop_vars)
    }

    /// The scope that starts the shell the frame is in: its root or the
    /// innermost subshell. It holds the shell's variables and what the
    /// shell carries.
    fn base_ctx(&self) -> Option<&Ctx> {
        let base = self.ctxs.last()?.base;
        self.ctxs.get(base)
    }

    /// The variables a path may name where the frame is: as the first 0.4.0 build
    /// read them (the loop variables and the environment), or `with_set`
    /// also what the assignments and the like bind, looked at first.
    fn vars(&self, with_set: bool) -> Vars<'_> {
        let base = self.base_ctx();
        let shell = base.map(|c| &*c.loop_vars);
        Vars {
            set: match shell {
                Some(s) if with_set => &s.set,
                _ => &[],
            },
            loops: shell.map_or(&[], |s| &s.loops),
            env: base.map_or(&[], |c| c.carried.as_slice()),
        }
    }

    /// A share of what the shell carries where the frame is (`ShellEnv`),
    /// for a subshell or a command that starts here. O(1).
    fn carried(&self) -> ShellEnv {
        self.base_ctx().map(|c| Rc::clone(&c.carried)).unwrap_or_default()
    }

    /// The assignments and the like bind something where the frame is: a
    /// path is then also read with `vars(true)`.
    fn has_set(&self) -> bool {
        self.shell_vars().is_some_and(|s| !s.set.is_empty())
    }

    /// A share of the loop variables in scope, for a script that starts
    /// here. O(1).
    fn loop_vars(&self) -> LoopVars {
        self.base_ctx().map(|c| Rc::clone(&c.loop_vars)).unwrap_or_default()
    }

    fn top(&mut self) -> &mut Ctx {
        if self.ctxs.is_empty() {
            let mut root = Ctx::new(Group::Root, 0, self.start);
            root.conditional = self.conditional;
            self.ctxs.push(root);
        }
        let last = self.ctxs.len() - 1;
        &mut self.ctxs[last]
    }

    /// True when a redirect here belongs to the group or loop that just
    /// closed (`done < file`, `(cmd) > out`), and so to the commands
    /// already emitted. It is then recorded on the last of them without
    /// starting a new pipeline member: such a redirect must not change how
    /// the commands before it are classified (piped, status masked). After
    /// an operator, or at the start, a redirect opens a command of its own.
    fn redirect_belongs_to_closed_group(&self, out: &[SimpleCommand]) -> bool {
        !self.cur.started && self.after_group && !out.is_empty()
    }

    /// Records `< file` on the command that reads it.
    /// True when the last command listed runs where a command of this
    /// scope would run now. It does not inside `( cd x && cmd )`, whose
    /// redirect (`( ... ) > file`) is opened outside.
    fn last_runs_here(&mut self, out: &[SimpleCommand]) -> bool {
        let Some(last) = out.last() else { return true };
        match self.top().dirs.as_deref() {
            None => last.dirs.is_empty() && !last.dir_unknown,
            Some(dirs) => dirs.places() == (last.dirs.clone(), last.dir_unknown),
        }
    }

    fn note_input_file(&mut self, out: &mut [SimpleCommand], source: String, carry: &mut Carry, opaque: &mut BTreeSet<Opaque>) {
        if is_ignored_input_file(&source) || self.cur.in_test() {
            return;
        }
        for (n, source) in self.with_bound(source, carry, opaque).into_iter().enumerate() {
            if is_ignored_input_file(&source) {
                continue;
            }
            let room_on_last = out.last().is_some_and(|last| last.input_files.len() < RESOLVED_TARGETS);
            let files = if self.redirect_belongs_to_closed_group(out) && room_on_last && self.last_runs_here(out) {
                match out.last_mut() {
                    Some(last) => &mut last.input_files,
                    None => return,
                }
            } else {
                self.begin(out);
                &mut self.cur.input_files
            };
            if n > 0 && files.len() >= RESOLVED_TARGETS {
                opaque.insert(Opaque::CarryLimit);
            }
            push_path(files, source);
        }
    }

    /// Records `> file` on the command that writes it. On its own
    /// (`> file` truncates the file) it is a command.
    /// A path held in a variable the line binds (`> "$f"`) is recorded as
    /// typed and with each value put in.
    fn note_write_target(&mut self, out: &mut [SimpleCommand], target: String, carry: &mut Carry, opaque: &mut BTreeSet<Opaque>) {
        if is_ignored_write_target(&target) || self.cur.in_test() {
            return;
        }
        for (n, target) in self.with_bound(target, carry, opaque).into_iter().enumerate() {
            // (When the last command has as many targets as are resolved
            // through symlinks, the redirect opens a command of its own,
            // where it is resolved too.)
            let room_on_last = out.last().is_some_and(|last| last.write_targets.len() < RESOLVED_TARGETS);
            let targets = if self.redirect_belongs_to_closed_group(out) && room_on_last && self.last_runs_here(out) {
                match out.last_mut() {
                    Some(last) => &mut last.write_targets,
                    None => return,
                }
            } else {
                self.begin(out);
                &mut self.cur.write_targets
            };
            if n > 0 && targets.len() >= RESOLVED_TARGETS {
                opaque.insert(Opaque::CarryLimit);
            }
            push_write_target(targets, target);
        }
    }

    fn begin(&mut self, out: &mut [SimpleCommand]) {
        if !self.cur.started {
            self.cur.started = true;
            self.top().begin_member(out);
        }
    }

    fn open_group(&mut self, kind: Group, out: &mut [SimpleCommand]) {
        let fn_body = kind == Group::Brace && std::mem::take(&mut self.fn_pending);
        // A subshell starts a shell of its own, with a share of the loop
        // variables and of what the shell carries; a brace group uses those
        // of the shell it is in. Either way nothing is copied.
        let (loop_vars, carried, base) = match kind {
            Group::Paren => (self.loop_vars(), self.carried(), self.ctxs.len().max(1)),
            _ => (LoopVars::default(), ShellEnv::default(), self.ctxs.last().map_or(0, |c| c.base)),
        };
        let top = self.top();
        top.begin_member(out);
        // What the group reads on its standard input.
        let member = top.members;
        let fed = top.piped_text.take().and_then(|(m, text)| (m + 1 == member).then_some(text));
        let stdin_pipe = match member {
            1 => top.stdin_pipe.clone(),
            _ => Some(Rc::new(RefCell::new(fed))),
        };
        // A group after `||` is not a plain `exit N`.
        top.flush_or(out);
        let depth = if kind == Group::Paren { top.depth.saturating_add(1) } else { top.depth };
        let mut ctx = Ctx::new(kind, depth, out.len());
        ctx.pipefail = top.pipefail;
        ctx.carried = carried;
        ctx.loop_vars = loop_vars;
        ctx.base = base;
        ctx.conditional = top.conditional || top.after_or || fn_body;
        ctx.stdin_pipe = stdin_pipe;
        // The group starts where the shell is, with and-or lists of its own.
        if let Some(dirs) = top.dirs.as_deref_mut() {
            dirs.before_or = None;
            let mut inner = DirState::starting_at(dirs.at.clone());
            inner.stack = Rc::clone(&dirs.stack);
            ctx.dirs = Some(Box::new(inner));
        }
        self.ctxs.push(ctx);
    }

    fn close_group(&mut self, kind: Group, out: &mut [SimpleCommand], opaque: &mut BTreeSet<Opaque>) {
        if self.ctxs.len() > 1 && self.top().kind == kind {
            self.top().end_pipeline(out);
            self.top().flush_or(out);
            let Some(closed) = self.ctxs.pop() else { return };
            if closed.kind == Group::Brace {
                // `{ set -o pipefail; }` holds in the shell the group is in.
                self.top().pipefail = closed.pipefail;
                // `{ cd x; }` moves the shell it is in, or does not: the
                // group may have been skipped (`a || { cd x; }`, a function
                // body) or run as a pipeline member. `( cd x )` moves a copy.
                if let Some(mut inner) = closed.dirs {
                    inner.list_ends();
                    let outer = self.top().dirs.get_or_insert_with(|| Box::new(DirState::start()));
                    for place in inner.at {
                        add_place(&mut outer.at, place);
                    }
                }
            }
        } else {
            opaque.insert(Opaque::Syntax);
        }
    }

    /// Advances until the frame is finished (returns true) or nested scripts
    /// must be walked first (returns false with `nested` filled).
    fn step(
        &mut self,
        out: &mut Vec<SimpleCommand>,
        opaque: &mut BTreeSet<Opaque>,
        nested: &mut Vec<Nested>,
        carry: &mut Carry,
    ) -> bool {
        if self.extend_last {
            self.top().last.1 = out.len();
            self.extend_last = false;
        }
        loop {
            if carry.listed.full(self.source) {
                return false;
            }
            if self.pos >= self.toks.len() {
                if self.cur.started {
                    self.finish(out, opaque, nested, carry);
                    if !nested.is_empty() {
                        return false;
                    }
                    continue;
                }
                if self.ctxs.len() > 1 {
                    opaque.insert(Opaque::Unterminated);
                }
                while let Some(mut c) = self.ctxs.pop() {
                    c.end_pipeline(out);
                    c.flush_or(out);
                    if c.kind == Group::Brace {
                        if let Some(outer) = self.ctxs.last_mut() {
                            outer.pipefail = c.pipefail;
                        }
                    }
                    if self.same_shell && c.kind != Group::Paren {
                        if let Some(mut dirs) = c.dirs.take() {
                            dirs.list_ends();
                            self.left_at.get_or_insert_with(Vec::new).extend(dirs.at);
                        }
                    }
                }
                if self.force_masked {
                    mask(out, self.start, usize::MAX);
                }
                return true;
            }
            let terminator = matches!(self.toks[self.pos], Tok::Op(_) | Tok::LParen | Tok::RParen);
            if terminator {
                if self.cur.in_test() && !matches!(self.toks[self.pos], Tok::Op(Operator::Seq | Operator::Pipe | Operator::Background)) {
                    self.pos += 1;
                    continue;
                }
                if self.cur.started {
                    if matches!(self.toks[self.pos], Tok::LParen) && !self.cur.words.is_empty() {
                        // `f() { ...; }` or a stray parenthesis.
                        opaque.insert(Opaque::Syntax);
                        self.fn_pending = true;
                    }
                    self.finish(out, opaque, nested, carry);
                    if !nested.is_empty() {
                        return false;
                    }
                    continue;
                }
            }
            let tok = std::mem::replace(&mut self.toks[self.pos], Tok::Taken);
            self.pos += 1;
            match tok {
                Tok::Taken => {}
                Tok::Op(op) => {
                    self.end_swallow(opaque);
                    self.after_group = false;
                    self.top().operator(op, out);
                }
                Tok::LParen => {
                    self.end_swallow(opaque);
                    self.after_group = false;
                    self.open_group(Group::Paren, out);
                }
                Tok::RParen => {
                    self.end_swallow(opaque);
                    self.close_group(Group::Paren, out, opaque);
                    self.after_group = true;
                }
                Tok::Redirect(w) => {
                    self.cur.redirects += 1;
                    if !w.subs.is_empty() {
                        self.begin(out);
                        self.cur.subs.extend(w.subs);
                    }
                }
                Tok::InputRedirect(w) => {
                    self.cur.redirects += 1;
                    if !w.subs.is_empty() {
                        self.begin(out);
                        self.cur.subs.extend(w.subs);
                    }
                    self.note_input_file(out, w.text, carry, opaque);
                }
                Tok::OutputRedirect(w) => {
                    self.cur.redirects += 1;
                    if !w.subs.is_empty() {
                        self.begin(out);
                        self.cur.subs.extend(w.subs);
                    }
                    self.note_write_target(out, w.text, carry, opaque);
                }
                Tok::ReadWriteRedirect(w) => {
                    self.cur.redirects += 1;
                    if !w.subs.is_empty() {
                        self.begin(out);
                        self.cur.subs.extend(w.subs);
                    }
                    self.note_input_file(out, w.text.clone(), carry, opaque);
                    self.note_write_target(out, w.text, carry, opaque);
                }
                Tok::HereString(w) => {
                    self.cur.redirects += 1;
                    self.begin(out);
                    self.cur.subs.extend(w.subs);
                    self.cur.stdin_script = Some(w.text);
                }
                Tok::Heredoc(idx) => {
                    self.cur.redirects += 1;
                    self.begin(out);
                    if let Some(doc) = self.heredocs.get_mut(idx) {
                        self.cur.reading_subs.append(&mut doc.subs);
                        self.cur.stdin_script = Some(std::mem::take(&mut doc.body));
                    }
                }
                Tok::Word(w) => {
                    self.word(w, out, opaque);
                    if !self.swallowed_subs.is_empty() {
                        self.walk_swallowed_subs(nested, carry, opaque);
                        return false;
                    }
                }
            }
        }
    }

    /// The words being dropped are over (an operator or a parenthesis came).
    fn end_swallow(&mut self, opaque: &mut BTreeSet<Opaque>) {
        self.swallow = false;
        self.end_for_header(opaque);
    }

    /// The header of a `for` or `select` loop is over: its variable takes
    /// the words of the list (`"$@"` when there is no `in`) in the commands
    /// that follow.
    fn end_for_header(&mut self, opaque: &mut BTreeSet<Opaque>) {
        let Some(header) = self.for_header.take() else { return };
        let Some(name) = header.name else { return };
        let mut bound = header.bound;
        if header.stage != ForStage::List {
            bound.values = vec!["$@".to_owned()];
        }
        bind_loop_var(&mut self.ctxs, &name, &Rc::new(bound), opaque);
    }

    /// The command substitutions of the words just dropped run (`for f in
    /// $(ls)`, `case $(x) in`): their scripts are walked next, masked, and
    /// as commands that may not run (the loop or `case` is a compound).
    fn walk_swallowed_subs(&mut self, nested: &mut Vec<Nested>, carry: &mut Carry, opaque: &mut BTreeSet<Opaque>) {
        let loop_vars = self.loop_vars();
        let env = carry.copy(self.carried().as_slice(), opaque);
        let ctx = self.top();
        let depth = ctx.depth.saturating_add(1);
        let dirs = ctx.dirs.as_deref().map(|d| Box::new(DirState::starting_at(d.at.clone())));
        for script in std::mem::take(&mut self.swallowed_subs) {
            nested.push(Nested {
                script,
                depth,
                force_masked: true,
                conditional: true,
                pipefail: false,
                shell_env: carry.copy(&env, opaque),
                dirs: dirs.clone(),
                same_shell: false,
                loop_vars: loop_vars.clone(),
                reading: true,
            });
        }
    }

    /// `path` and the paths it names through the variables the line binds.
    fn with_bound(&self, path: String, carry: &mut Carry, opaque: &mut BTreeSet<Opaque>) -> Vec<String> {
        // As the first 0.4.0 build read it, then with what the assignments and the
        // like bind, each within an allowance of its own.
        let found = if path.contains('$') && !self.ctxs.is_empty() {
            let mut found = bound_paths(&path, &self.vars(false), &mut carry.substitutions, opaque);
            if self.has_set() {
                for p in bound_paths(&path, &self.vars(true), &mut carry.set_substitutions, opaque) {
                    push_path(&mut found, p);
                }
            }
            found
        } else {
            Vec::new()
        };
        let mut all = Vec::with_capacity(1 + found.len());
        all.push(path);
        all.extend(found);
        all
    }

    /// `name=value` (or `name+=value`) in this shell, up to a subshell. A
    /// bare assignment or `export` (`carried`) is carried to the commands
    /// after it and ends a loop's binding of `name`, as in the first 0.4.0 build,
    /// which read `declare` and its kind not at all. For all of them, a
    /// path a later command names through `name` is also judged as
    /// `assigned_values` says.
    fn assign(&mut self, name: &str, value: &str, appends: bool, carried: bool, carry: &mut Carry, opaque: &mut BTreeSet<Opaque>) {
        let bound = self.assigned_values(name, value, appends, carry, opaque);
        if carried {
            carry_in(&mut self.ctxs, name, value, opaque);
            unbind_loop_var(&mut self.ctxs, name);
        }
        match bound {
            Some(bound) => bind_in(&mut self.ctxs, VarList::Set, name, &Rc::new(bound), opaque),
            // Not carried, the value is not in the environment: bound here.
            None if !carried => {
                let bound = Bound { values: vec![value.to_owned()], unknown: false };
                bind_in(&mut self.ctxs, VarList::Set, name, &Rc::new(bound), opaque);
            }
            None => unbind_in(&mut self.ctxs, VarList::Set, name),
        }
    }

    /// What `name` holds after `name=value` (or `name+=value`), for a path
    /// a later command names through it, when the value as typed does not
    /// say it all: the value with the variables the line binds put in now,
    /// as the shell does (`D=a; F=$D/x; D=b`: `F` is `a/x`), after what
    /// `name` held for `+=`. The value as typed is kept among them and read
    /// where the path is, as the first 0.4.0 build read it (`b/x`, and `+=` as `=`),
    /// so that no path read before is missed. Unknown, which makes such a
    /// path opaque, when the value holds a command's output or a variable
    /// that does, when `+=` adds to a value the line does not set, or past
    /// `MAX_ASSIGNED_VALUES` values. `None` when the value as typed is all
    /// there is. O(length of the value) and the values it takes, at most
    /// `MAX_ASSIGNED_VALUES`, within the line's `Carry::set_substitutions`:
    /// the texts the value names are taken from it as `bound_paths` makes
    /// them, and each value `+=` makes by its length before it is made.
    fn assigned_values(
        &self,
        name: &str,
        value: &str,
        appends: bool,
        carry: &mut Carry,
        opaque: &mut BTreeSet<Opaque>,
    ) -> Option<Bound> {
        if self.ctxs.is_empty() {
            return None;
        }
        let vars = self.vars(true);
        // What could not be followed in the value counts where `name` is
        // used, not here; but a spent allowance is the line's.
        let mut missed = BTreeSet::new();
        let now = if value.contains('$') && !vars.is_empty() {
            bound_paths(value, &vars, &mut carry.set_substitutions, &mut missed)
        } else {
            Vec::new()
        };
        if missed.contains(&Opaque::CarryLimit) {
            opaque.insert(Opaque::CarryLimit);
        }
        if !appends && now.is_empty() && missed.is_empty() {
            return None;
        }
        // The value as typed comes first, so that no cap drops it.
        let mut bound = Bound {
            values: vec![value.to_owned()],
            unknown: !missed.is_empty() || value.contains("$(") || value.contains('`'),
        };
        let made = if now.is_empty() { vec![value.to_owned()] } else { now };
        // Room for one more value of `len` bytes: past `MAX_ASSIGNED_VALUES`
        // values, or past the line's allowance, the rest are not made and
        // the binding is unknown. `false` then, to stop.
        let mut room = |bound: &mut Bound, len: usize, opaque: &mut BTreeSet<Opaque>| {
            if bound.values.len() >= MAX_ASSIGNED_VALUES || !carry.set_substitutions.take(1, len, opaque) {
                bound.unknown = true;
                return false;
            }
            true
        };
        if appends {
            match vars.get(name) {
                Some((before, before_unknown)) => {
                    bound.unknown |= before_unknown;
                    'made: for b in before {
                        for m in &made {
                            // Taken before the text is made.
                            if !room(&mut bound, b.len() + m.len(), opaque) {
                                break 'made;
                            }
                            let v = format!("{b}{m}");
                            if !bound.values.contains(&v) {
                                bound.values.push(v);
                            }
                        }
                    }
                }
                // What it held before the line is not known.
                None => bound.unknown = true,
            }
        } else {
            // These texts were taken from the allowance as they were made.
            for m in made {
                if bound.values.len() >= MAX_ASSIGNED_VALUES {
                    bound.unknown = true;
                    break;
                }
                if !bound.values.contains(&m) {
                    bound.values.push(m);
                }
            }
        }
        Some(bound)
    }

    fn word(&mut self, mut w: Word, out: &mut [SimpleCommand], opaque: &mut BTreeSet<Opaque>) {
        self.after_group = !self.swallow && !self.cur.started && w.plain() && matches!(w.text.as_str(), "fi" | "done" | "esac" | "}");
        if self.swallow {
            // A dropped word may hold a command substitution, which runs.
            let from_command = !w.subs.is_empty();
            self.swallowed_subs.append(&mut w.subs);
            if w.plain() && w.text == "{" {
                self.end_swallow(opaque);
                self.open_group(Group::Brace, out);
                return;
            }
            if let Some(header) = self.for_header.as_mut() {
                match header.stage {
                    ForStage::Name => {
                        let name = w.plain() && !w.text.starts_with(|c: char| c.is_ascii_digit())
                            && !w.text.is_empty()
                            && w.text.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
                        header.name = name.then(|| w.text.clone());
                        header.stage = ForStage::AfterName;
                        return;
                    }
                    ForStage::AfterName if w.plain() && w.text == "in" => {
                        header.stage = ForStage::List;
                        return;
                    }
                    // `for x do ...; done`: `do` right after the name starts
                    // the body. After `in` it is a word of the list.
                    ForStage::AfterName if w.plain() && w.text == "do" => {
                        self.end_swallow(opaque);
                        return;
                    }
                    ForStage::List => header.add(&w, from_command),
                    ForStage::AfterName => {}
                }
            }
            return;
        }
        if !self.cur.started && w.plain() {
            match w.text.as_str() {
                "then" | "else" | "elif" | "do" => return,
                "if" | "while" | "until" => {
                    self.compound = self.compound.saturating_add(1);
                    return;
                }
                "fi" | "done" | "esac" => {
                    self.compound = self.compound.saturating_sub(1);
                    return;
                }
                "!" => {
                    self.top().negated = true;
                    return;
                }
                "{" => {
                    self.open_group(Group::Brace, out);
                    return;
                }
                "}" => {
                    self.close_group(Group::Brace, out, opaque);
                    return;
                }
                "for" | "select" => {
                    self.compound = self.compound.saturating_add(1);
                    self.swallow = true;
                    self.for_header = Some(ForHeader::new());
                    return;
                }
                "case" => {
                    self.compound = self.compound.saturating_add(1);
                    self.swallow = true;
                    opaque.insert(Opaque::Syntax);
                    return;
                }
                "function" => {
                    self.fn_pending = true;
                    self.swallow = true;
                    opaque.insert(Opaque::Syntax);
                    return;
                }
                _ => {}
            }
        }
        self.begin(out);
        self.cur.subs.append(&mut w.subs);
        if self.cur.words.is_empty() {
            if let Some(pair) = w.assignment() {
                self.cur.env.push(pair);
                self.cur.env_appends.push(w.appends());
                return;
            }
        }
        self.cur.words.push(w);
    }

    /// Emits the collected simple command, the commands it wraps, and the
    /// scripts to walk next.
    fn finish(
        &mut self,
        out: &mut Vec<SimpleCommand>,
        opaque: &mut BTreeSet<Opaque>,
        nested: &mut Vec<Nested>,
        carry: &mut Carry,
    ) {
        let mut cur = std::mem::take(&mut self.cur);
        let in_compound = self.compound > 0;
        let next_op = match self.toks.get(self.pos) {
            Some(Tok::Op(op)) => Some(*op),
            _ => None,
        };
        let loop_vars = self.loop_vars();
        let carried = self.carried();
        // What a group, a substitution or another script prints may go
        // elsewhere (`{ ...; } > log`, `x=$(...)`, `sh -c '...' > log`).
        let prints_here = self.source == Source::Line && self.ctxs.len() == 1;
        let ctx = self.top();
        // A fixed text the member before this one wrote into the pipe, and
        // the one this command writes for the next.
        let member = ctx.members;
        let mut fed = ctx.piped_text.take().and_then(|(m, text)| (m + 1 == member).then_some(text));
        let fed_patch = ctx.piped_patch.take().and_then(|(m, text)| (m + 1 == member).then_some(text));
        if matches!(next_op, Some(Operator::Pipe)) {
            ctx.piped_text = fixed_output(&cur).map(|text| (member, text));
            ctx.piped_patch = patch_output(&cur).map(|text| (member, text));
        }
        let depth = ctx.depth;
        let inner_depth = depth.saturating_add(1);
        let later_member = ctx.members > 1;
        // The first member of a pipeline in a group that reads a pipe
        // reads it too (`echo 'npm i' | (sh)`).
        let group_pipe = if member == 1 { ctx.stdin_pipe.clone() } else { None };
        let reads_pipe = later_member || group_pipe.is_some();
        let conditional = ctx.conditional || ctx.after_or || in_compound;
        // Not where a function may be what `echo` names.
        let echoes_status = prints_here
            && ctx.status_is_last
            && member == 1
            && !conditional
            && !matches!(next_op, Some(Operator::Pipe | Operator::Background))
            && !opaque.contains(&Opaque::Syntax)
            && echoes_a_status(&cur);
        // `! cd x` and `a || cd x`: what follows does not depend on the
        // `cd` having worked.
        let cd_unsure = ctx.negated || ctx.after_or;
        // Where this command runs, and where a script it starts begins.
        let place = ctx.dirs.as_deref().map(DirState::places);
        let nested_dirs = ctx.dirs.as_deref().map(|d| Box::new(DirState::starting_at(d.at.clone())));
        let first = out.len();
        // `cmd < file`: what it reads on its standard input is a file.
        let reads_a_file = !cur.input_files.is_empty();
        // A statement that only assigns (`A=1; B=2`) runs nothing that could
        // carry the assignments before it, so it takes no copy of them.
        let runs = !cur.words.is_empty()
            || !cur.subs.is_empty()
            || !cur.reading_subs.is_empty()
            || !cur.write_targets.is_empty()
            || !cur.input_files.is_empty();
        let base_env = if runs { carry.copy(carried.as_slice(), opaque) } else { Vec::new() };
        let subs = cur.subs.drain(..).map(|s| (s, false));
        for (script, reading) in subs.chain(cur.reading_subs.drain(..).map(|s| (s, true))) {
            nested.push(Nested {
                script,
                depth: inner_depth,
                force_masked: true,
                conditional,
                pipefail: false,
                shell_env: carry.copy(&base_env, opaque),
                dirs: nested_dirs.clone(),
                same_shell: false,
                loop_vars: loop_vars.clone(),
                reading,
            });
        }
        let words = &cur.words;
        let dir_command = dir_command(words);
        // Bare variable assignments (`HUSKY=0; export HUSKY; git commit`): carry
        // them forward to subsequent commands in the same shell scope so they
        // cannot bypass env/pattern rules.
        if words.is_empty() && !cur.env.is_empty() {
            for (n, (k, v)) in cur.env.iter().enumerate() {
                self.assign(k, v, cur.env_appends.get(n).copied().unwrap_or(false), true, carry, opaque);
            }
        }
        if words.is_empty()
            && (!cur.write_targets.is_empty() || !cur.input_files.is_empty())
            && carry.listed.add(self.source, opaque)
        {
            out.push(SimpleCommand {
                program: String::new(),
                program_raw: String::new(),
                args: Vec::new(),
                env: merge_env(carry.copy(&base_env, opaque), std::mem::take(&mut cur.env), opaque),
                text: String::new(),
                depth,
                piped: false,
                status_masked: false,
                operator_after: None,
                conditional,
                write_targets: std::mem::take(&mut cur.write_targets),
                input_files: std::mem::take(&mut cur.input_files),
                ..SimpleCommand::default()
            });
        }
        // (start, end, environment, may not run, where a launcher started
        // it when that is not where the line is)
        let mut queue: VecDeque<Queued> = VecDeque::new();
        queue.push_back((0, words.len(), merge_env(base_env, std::mem::take(&mut cur.env), opaque), conditional, None));
        let mut emitted = 0;
        // (name, value, `+=`) set by `export`, `declare` and their kind.
        let mut exported: Vec<(String, String, bool)> = Vec::new();
        // They come from `export`, which is carried to the commands after.
        let mut exports = false;
        let mut unset_names: Vec<String> = Vec::new();
        // Names set to what the line does not spell out (`read F`).
        let mut unknown_names: Vec<String> = Vec::new();
        // Commands a launcher started in a directory of its own.
        let mut moved: Vec<(usize, Vec<Place>)> = Vec::new();
        while let Some((a, b, env, conditional, places)) = queue.pop_front() {
            if a >= b || b > words.len() {
                continue;
            }
            if emitted >= MAX_UNWRAP {
                opaque.insert(Opaque::TooDeep);
                break;
            }
            emitted += 1;
            // What a launcher runs is a source of its own.
            let source = if emitted == 1 || self.source == Source::Reading { self.source } else { Source::Nested };
            if !carry.listed.add(source, opaque) {
                break;
            }
            let w0 = &words[a];
            let base = basename(&w0.text);
            let program = normalize_program(&w0.text).into_owned();
            if w0.dynamic && (base.is_empty() || w0.text.len() - base.len() < w0.last_dyn_end) {
                opaque.insert(Opaque::DynamicProgram);
            }
            if emitted == 1 && matches!(program.as_str(), "export" | "declare" | "typeset" | "local" | "readonly") {
                exports = program == "export";
                declared(&program, &words[a + 1..b], &mut exported, &mut unknown_names);
            } else if emitted == 1 && matches!(program.as_str(), "read" | "mapfile" | "readarray" | "printf") {
                read_into(&program, &words[a + 1..b], &mut unknown_names);
            } else if emitted == 1 && program == "unset" {
                for w in &words[a + 1..b] {
                    if !w.text.starts_with('-') {
                        unset_names.push(w.text.clone());
                    }
                }
            }
            let args: Vec<String> = words[a + 1..b].iter().map(|w| w.text.clone()).collect();
            let mut text = program.clone();
            for arg in &args {
                text.push(' ');
                text.push_str(arg);
            }
            let mut write_targets = if emitted == 1 {
                std::mem::take(&mut cur.write_targets)
            } else {
                Vec::new()
            };
            let mut write_trees = Vec::new();
            let redirected = write_targets.len();
            extract_command_write_targets(&program, &args, &mut write_targets, &mut write_trees);
            // `rm "$f"` in `for f in a b`: the paths `$f` names too.
            // As the first 0.4.0 build read them, then with what the assignments and
            // the like bind, each within a budget of its own.
            if !self.ctxs.is_empty() {
                let ignored = is_ignored_write_target;
                let has_set = self.has_set();
                let (trees, targets) = (write_trees.len(), write_targets.len());
                add_bound_paths(&mut write_trees, (0, trees), &self.vars(false), &mut carry.substitutions, opaque, ignored);
                if has_set {
                    add_bound_paths(&mut write_trees, (0, trees), &self.vars(true), &mut carry.set_substitutions, opaque, ignored);
                }
                for tree in &write_trees[trees..] {
                    push_write_target(&mut write_targets, tree.clone());
                }
                add_bound_paths(&mut write_targets, (redirected, targets), &self.vars(false), &mut carry.substitutions, opaque, ignored);
                if has_set {
                    add_bound_paths(&mut write_targets, (redirected, targets), &self.vars(true), &mut carry.set_substitutions, opaque, ignored);
                }
            }
            if is_apply_patch(&program) {
                // Codex's patch tool, run from the shell: the patch is its
                // argument, arrives as a here-document, or is a fixed text
                // piped into it. Every file it names is recorded, as for
                // any other command. A patch it reads from a pipe or a file
                // of anything else is not on the line: opaque.
                let body = args
                    .first()
                    .filter(|a| a.contains("*** "))
                    .map(String::as_str)
                    .or(cur.stdin_script.as_deref())
                    .or(fed_patch.as_deref().filter(|_| later_member));
                match body {
                    Some(body) => {
                        for path in apply_patch_paths(body) {
                            push_write_target(&mut write_targets, path);
                        }
                    }
                    // A later pipeline member, or the first one in a group
                    // that reads a pipe (`... | { apply_patch; }`).
                    None if reads_pipe || reads_a_file => {
                        opaque.insert(Opaque::DynamicTarget);
                    }
                    None => {}
                }
            }
            let input_files = if emitted == 1 { std::mem::take(&mut cur.input_files) } else { Vec::new() };
            let mut cmd = SimpleCommand {
                program: program.clone(),
                program_raw: w0.text.clone(),
                args,
                env,
                text,
                depth,
                piped: false,
                status_masked: false,
                operator_after: None,
                conditional,
                write_targets,
                write_trees,
                ..SimpleCommand::default()
            };
            // `cat "$f"` in `for f in a b`: the files `$f` names too (the
            // `< "$f"` redirects have theirs already).
            if !self.ctxs.is_empty() {
                cmd.bound_reads = bound_reads(&cmd, &self.vars(true), &mut carry.set_substitutions, opaque);
            }
            cmd.input_files = input_files;
            cmd.echoes_status = echoes_status && emitted == 1;
            out.push(cmd);
            if let Some(places) = &places {
                moved.push((out.len() - 1, places.clone()));
            }
            // Where a script this command starts begins.
            let script_dirs = match &places {
                Some(places) => Some(Box::new(DirState::starting_at(places.clone()))),
                None => nested_dirs.clone(),
            };
            let cmd_env = &out[out.len() - 1].env;
            let rest = &words[a + 1..b];
            // These run their command zero or many times, or forever.
            let inner_conditional =
                conditional || matches!(program.as_str(), "find" | "parallel" | "trap" | "watch" | "xargs");
            let unwrap = if is_element_assignment(w0) {
                // `a[0]=x npm i`: bash takes the first word for an
                // assignment it refuses, and runs the command after it. The
                // word stays the program, as it was read before.
                element_assignment_command(rest)
            } else {
                unwrap_command(&program, rest)
            };
            match unwrap {
                Unwrap::None => {}
                Unwrap::Wrapped(ranges) => {
                    for r in ranges {
                        let env = merge_env(carry.copy(cmd_env, opaque), r.env, opaque);
                        let places = launched_places(&places, &nested_dirs, r.chdir.as_ref());
                        queue.push_back((a + 1 + r.start, a + 1 + r.end, env, inner_conditional || r.maybe, places));
                    }
                }
                Unwrap::Script { script, pipefail } => {
                    if other_shell(&program).is_some() {
                        // Read as a POSIX script, which it is not.
                        opaque.insert(Opaque::Syntax);
                    }
                    nested.push(Nested {
                        script,
                        depth: inner_depth,
                        force_masked: false,
                        conditional: inner_conditional,
                        pipefail,
                        shell_env: carry.copy(cmd_env, opaque),
                        dirs: script_dirs.clone(),
                        same_shell: program == "eval",
                        loop_vars: loop_vars.clone(),
                        reading: false,
                    });
                    self.extend_last = true;
                }
                Unwrap::Mixed { script, ranges } => {
                    // At most one of the two runs.
                    for r in ranges {
                        let env = merge_env(carry.copy(cmd_env, opaque), r.env, opaque);
                        let places = launched_places(&places, &nested_dirs, r.chdir.as_ref());
                        queue.push_back((a + 1 + r.start, a + 1 + r.end, env, true, places));
                    }
                    nested.push(Nested {
                        script,
                        depth: inner_depth,
                        force_masked: false,
                        conditional: true,
                        pipefail: false,
                        shell_env: carry.copy(cmd_env, opaque),
                        dirs: script_dirs.clone(),
                        same_shell: false,
                        loop_vars: loop_vars.clone(),
                        reading: true,
                    });
                    self.extend_last = true;
                }
                Unwrap::Stdin { pipefail } => match cur.stdin_script.take() {
                    Some(script) => {
                        if other_shell(&program).is_some() {
                            opaque.insert(Opaque::Syntax);
                        }
                        nested.push(Nested {
                            script,
                            depth: inner_depth,
                            force_masked: false,
                            conditional,
                            pipefail,
                            shell_env: carry.copy(cmd_env, opaque),
                            dirs: script_dirs.clone(),
                            same_shell: false,
                            loop_vars: loop_vars.clone(),
                            reading: false,
                        });
                        self.extend_last = true;
                    }
                    None if reads_pipe => {
                        opaque.insert(Opaque::StdinScript);
                        // `echo 'npm i' | sh`: the text is read as well,
                        // as commands that may run. The line stays opaque.
                        // A shell with a syntax of its own does not take
                        // the text from a shell after it in the group.
                        let text = if other_shell(&program).is_none() {
                            fed.take().or_else(|| group_pipe.as_ref().and_then(|p| p.borrow_mut().take()))
                        } else {
                            None
                        };
                        if let Some(script) = text {
                            nested.push(Nested {
                                script,
                                depth: inner_depth,
                                force_masked: false,
                                conditional: true,
                                pipefail,
                                shell_env: carry.copy(cmd_env, opaque),
                                dirs: script_dirs.clone(),
                                same_shell: false,
                                loop_vars: loop_vars.clone(),
                                reading: true,
                            });
                            self.extend_last = true;
                        }
                    }
                    None => {}
                },
                Unwrap::Opaque(why) => {
                    opaque.insert(why);
                }
            }
        }
        // A name set to what the line does not spell out may also still
        // hold what it held, as the first 0.4.0 build read it (`F=.env; read F`):
        // those values are kept, and the binding is unknown. O(the names
        // and their values, up to MAX_ASSIGNED_VALUES each: a loop's list
        // has no such limit, and the first reading still has it all).
        let unknown_bound: Vec<(String, Rc<Bound>)> = if unknown_names.is_empty() || self.ctxs.is_empty() {
            Vec::new()
        } else {
            let vars = self.vars(true);
            unknown_names
                .iter()
                .map(|k| {
                    let values = vars.get(k).map(|(v, _)| v.iter().take(MAX_ASSIGNED_VALUES).cloned().collect()).unwrap_or_default();
                    (k.clone(), Rc::new(Bound { values, unknown: true }))
                })
                .collect()
        };
        for (k, v, appends) in &exported {
            self.assign(k, v, *appends, exports, carry, opaque);
        }
        for (k, bound) in &unknown_bound {
            bind_in(&mut self.ctxs, VarList::Set, k, bound, opaque);
        }
        if !unset_names.is_empty() {
            uncarry_in(&mut self.ctxs, &unset_names);
            for k in &unset_names {
                unbind_loop_var(&mut self.ctxs, k);
                unbind_in(&mut self.ctxs, VarList::Set, k);
            }
        }
        if let Some((dirs, unknown)) = place {
            if unknown || !dirs.is_empty() {
                for c in out.iter_mut().skip(first) {
                    c.dirs = dirs.clone();
                    c.dir_unknown = unknown;
                }
            }
        }
        for (at, places) in moved {
            if let Some(c) = out.get_mut(at) {
                (c.dirs, c.dir_unknown) = DirState::starting_at(places).places();
            }
        }
        // `a || exit 1` keeps a's failure; anything else after `||` hides it.
        let keeps_failure = out.get(first).is_some_and(exits_nonzero);
        // `cd x || exit 1`: past it, the `cd` worked.
        if let Some(dirs) = self.top().dirs.as_deref_mut() {
            if let Some(at) = dirs.before_or.take() {
                if keeps_failure {
                    dirs.at = at;
                }
            }
        }
        // `cd x &` moves a copy of the shell and nothing else.
        if let Some(command) = dir_command.filter(|_| next_op != Some(Operator::Background)) {
            // With `CDPATH`, `cd x` may go to an `x` somewhere else.
            let cdpath = out.get(first).is_some_and(|c| c.env.iter().any(|(k, v)| k == "CDPATH" && !v.is_empty()));
            // A pipeline member runs in a copy of the shell, except the
            // last one in some shells.
            let sure = !(cd_unsure || later_member || next_op == Some(Operator::Pipe));
            let dirs = self.top().dirs.get_or_insert_with(|| Box::new(DirState::start()));
            let unknown = Move::Unknown;
            match &command {
                DirCommand::Cd(to) => dirs.go(if cdpath { &unknown } else { to }, sure),
                DirCommand::Pushd(to) => {
                    let at = dirs.at.clone();
                    let stack = Rc::make_mut(&mut dirs.stack);
                    if stack.len() >= MAX_DIR_STACK {
                        stack.remove(0);
                    }
                    stack.push(at);
                    dirs.go(if cdpath { &unknown } else { to }, sure);
                }
                // Back to where `pushd` left, unless that failed and
                // pushed nothing.
                DirCommand::Popd => {
                    let popped = if dirs.stack.is_empty() { None } else { Rc::make_mut(&mut dirs.stack).pop() };
                    for place in popped.unwrap_or_else(|| vec![None]) {
                        add_place(&mut dirs.at, place);
                    }
                }
                DirCommand::Eval => add_place(&mut dirs.at, None),
            }
        }
        // `set -o pipefail` for the rest of this shell (up to a subshell).
        let pipefail = out.get(first).filter(|c| c.program == "set" && !conditional).and_then(|c| {
            let mut value = None;
            for pair in c.args.windows(2) {
                if pair[1] == "pipefail" && pair[0].len() >= 2 && pair[0].ends_with('o') {
                    match pair[0].as_bytes()[0] {
                        b'-' => value = Some(true),
                        b'+' => value = Some(false),
                        _ => {}
                    }
                }
            }
            value
        });
        if let Some(on) = pipefail {
            // Each brace group around hands it on as it closes: O(1) here.
            self.top().pipefail = on;
        }
        let top = self.top();
        if keeps_failure {
            top.or_mark = None;
        } else {
            top.flush_or(out);
        }
        top.last = (first, out.len());
    }
}

/// A shell variable name (`F`, `_x1`).
fn is_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && text.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// The `NAME=value` words of `export`, `declare`, `typeset`, `local` and
/// `readonly`, after their options, into `assigned` (with whether each is
/// `+=`). A name the options make hold what the line does not spell out
/// goes into `unknown` instead: a reference to another name (`-n`), an
/// array (`-a`, `-A`), a number worked out (`-i`), a value whose case is
/// changed (`-l`, `-u`, `-c`). `export -n` only stops exporting.
fn declared(program: &str, args: &[Word], assigned: &mut Vec<(String, String, bool)>, unknown: &mut Vec<String>) {
    let mut options = true;
    let mut changes = false;
    for w in args {
        if options {
            if w.text == "--" {
                options = false;
                continue;
            }
            if w.text.len() > 1 && w.text.starts_with(['-', '+']) {
                changes |= program != "export" && w.text.starts_with('-') && w.text[1..].contains(['n', 'a', 'A', 'i', 'l', 'u', 'c']);
                continue;
            }
            options = false;
        }
        if let Some((name, value)) = w.assignment() {
            if changes {
                unknown.push(name);
            } else {
                let appends = w.appends();
                assigned.push((name, value, appends));
            }
        }
    }
}

/// The names `read`, `mapfile` / `readarray` and `printf -v` set to what
/// they read or print, which the line does not spell out: into `unknown`.
fn read_into(program: &str, args: &[Word], unknown: &mut Vec<String>) {
    // The element of an array (`a[1]`) names the array.
    let mut add = |name: &str| {
        let name = name.split('[').next().unwrap_or(name);
        if is_name(name) {
            unknown.push(name.to_owned());
        }
    };
    if program == "printf" {
        match args.first().map(|w| w.text.as_str()) {
            Some("-v") => args.get(1).into_iter().for_each(|w| add(&w.text)),
            Some(t) if t.len() > 2 && t.starts_with("-v") => add(&t[2..]),
            _ => {}
        }
        return;
    }
    // Options that take a value; `read -a NAME` names an array.
    let (takes, default) = if program == "read" { ("adinNptu", "REPLY") } else { ("dnOsuCc", "MAPFILE") };
    let mut named = false;
    let mut i = 0;
    while let Some(w) = args.get(i) {
        let t = w.text.as_str();
        i += 1;
        if t == "--" {
            break;
        }
        if t.len() < 2 || !t.starts_with('-') {
            i -= 1;
            break;
        }
        for (at, c) in t[1..].char_indices() {
            if takes.contains(c) {
                let attached = &t[1 + at + c.len_utf8()..];
                let value = if attached.is_empty() {
                    i += 1;
                    args.get(i - 1).map(|w| w.text.as_str())
                } else {
                    Some(attached)
                };
                if c == 'a' && program == "read" {
                    value.into_iter().for_each(&mut add);
                    named = true;
                }
                break;
            }
        }
    }
    for w in args.get(i..).unwrap_or_default() {
        add(&w.text);
        named = true;
    }
    if !named {
        add(default);
    }
}

// ---------------------------------------------------------------------------
// Write-target extraction
// ---------------------------------------------------------------------------

fn is_ignored_write_target(target: &str) -> bool {
    target.is_empty()
        || target == "-"
        || target.starts_with('&')
        || matches!(target, "/dev/null" | "/dev/stdout" | "/dev/stderr" | "/dev/tty")
}

/// The files the file arguments of `cmd` (as `shell_read_targets` takes
/// them) name through the variables the line binds, for
/// `SimpleCommand::bound_reads`: as `bound_paths` puts them in, so a
/// variable whose values the line does not spell out makes the line
/// opaque. Nothing is done for a line that binds no variable, or a command
/// with no `$` in its arguments; otherwise O(arguments) and the paths put
/// in, within the line's `Carry::set_substitutions`.
fn bound_reads(cmd: &SimpleCommand, vars: &Vars<'_>, left: &mut Substitutions, opaque: &mut BTreeSet<Opaque>) -> Vec<String> {
    let mut found = Vec::new();
    if vars.is_empty() || !cmd.args.iter().any(|a| a.contains('$')) {
        return found;
    }
    for raw in ratchet_core::action::shell_read_targets(cmd) {
        if !raw.contains('$') {
            continue;
        }
        for path in bound_paths(&raw, vars, left, opaque) {
            if !is_ignored_input_file(&path) {
                push_path(&mut found, path);
            }
        }
    }
    found
}

fn is_ignored_input_file(source: &str) -> bool {
    source.is_empty() || source == "-" || source.starts_with('&') || matches!(source, "/dev/null" | "/dev/stdin" | "/dev/tty")
}

/// `apply_patch` and its old name: Codex's patch tool, which models also
/// run as a shell command.
fn is_apply_patch(program: &str) -> bool {
    matches!(program, "apply_patch" | "applypatch")
}

/// The files a patch in Codex's `apply_patch` format names, in patch
/// order and without repeats: the paths of its `*** Update File:`,
/// `*** Add File:`, `*** Delete File:` and `*** Move to:` lines.
pub fn apply_patch_paths(patch: &str) -> Vec<String> {
    const PREFIXES: [&str; 4] = ["*** Update File:", "*** Add File:", "*** Delete File:", "*** Move to:"];
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut paths = Vec::new();
    for line in patch.lines() {
        let trimmed = line.trim();
        let Some(rest) = PREFIXES.iter().find_map(|prefix| trimmed.strip_prefix(prefix)) else { continue };
        let path = rest.trim().trim_matches('"').trim_matches('\'');
        if !path.is_empty() && seen.insert(path) {
            paths.push(path.to_owned());
        }
    }
    paths
}

fn push_write_target(out: &mut Vec<String>, target: String) {
    if !is_ignored_write_target(&target) {
        push_path(out, target);
    }
}

/// Adds `path` to a list of paths, unless a scan of a short list finds it
/// there already; a longer list is cleared of repeats by `dedup_paths`.
fn push_path(list: &mut Vec<String>, path: String) {
    if list.len() >= SCAN_TARGETS || !list.contains(&path) {
        list.push(path);
    }
}

/// Removes the repeats of a list built with `push_path`, keeping the first
/// of each, in O(n log n). A list of at most `SCAN_TARGETS` has none.
fn dedup_paths(list: &mut Vec<String>) {
    if list.len() <= SCAN_TARGETS {
        return;
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let keep: Vec<bool> = list.iter().map(|p| seen.insert(p.as_str())).collect();
    drop(seen);
    let mut at = 0;
    list.retain(|_| {
        at += 1;
        keep[at - 1]
    });
}

fn extract_positional_targets(
    args: &[String],
    val_short: &str,
    val_long: &[&str],
    out: &mut Vec<String>,
) {
    let mut after_dd = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            if arg.starts_with("--") {
                i += if !arg.contains('=') && val_long.contains(&arg) { 2 } else { 1 };
                continue;
            }
            if arg.len() > 1 && arg.starts_with('-') {
                let cluster = &arg[1..];
                let takes = cluster.chars().position(|c| val_short.contains(c));
                let last = cluster.chars().count().saturating_sub(1);
                i += if takes == Some(last) { 2 } else { 1 };
                continue;
            }
        }
        push_write_target(out, arg.to_owned());
        i += 1;
    }
}

/// The short options of `cp`, `mv`, `ln` and `install` that take a value:
/// what follows one in a cluster is its value and no more options
/// (`-odaemon`, `-S.bat`).
fn copy_value_letters(program: &str) -> &'static str {
    match program {
        "install" => "mogSt",
        "cp" | "mv" | "ln" => "St",
        _ => "",
    }
}

/// The `-t` directory and the plain operands of `cp`, `mv`, `ln` or
/// `install`, each read with its own options that take a value.
fn copy_operands<'a>(program: &str, args: &'a [String]) -> (Option<&'a str>, Vec<&'a str>) {
    // `--context[=CTX]`, `--backup[=CONTROL]` and their kind take a value
    // only after `=`.
    let val_long: &[&str] = match program {
        "install" => &["--target-directory", "--mode", "--owner", "--group", "--suffix", "--strip-program"],
        "cp" => &["--target-directory", "--suffix", "--no-preserve", "--sparse"],
        _ => &["--target-directory", "--suffix"],
    };
    parse_copy_args(program, args, copy_value_letters(program), val_long)
}

/// The `-t` directory and the plain operands of a command that copies its
/// operands to the last of them (`cp`, `mv`, `ln`, `install`).
/// `val_short` and `val_long` are its options that take a value.
fn parse_copy_args<'a>(
    program: &str,
    args: &'a [String],
    val_short: &str,
    val_long: &[&str],
) -> (Option<&'a str>, Vec<&'a str>) {
    let mut after_dd = false;
    let mut target_dir: Option<&str> = None;
    let mut positionals: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            if arg.starts_with("--") {
                let full = full_long_option(program, val_long, arg);
                let attached = arg.split_once('=').map(|(_, value)| value);
                if attached.is_none() && val_long.contains(&full.as_ref()) {
                    i += 1;
                }
                if full.split('=').next() == Some("--target-directory") {
                    target_dir = attached.or_else(|| args.get(i).map(String::as_str)).or(target_dir);
                }
                i += 1;
                continue;
            }
            if arg.len() > 1 && arg.starts_with('-') {
                if let Some(at) = arg.find(|c| val_short.contains(c)) {
                    let mut value = Some(&arg[at + 1..]);
                    if at + 1 == arg.len() {
                        i += 1;
                        value = args.get(i).map(String::as_str);
                    }
                    if arg[at..].starts_with('t') {
                        target_dir = value.or(target_dir);
                    }
                }
                i += 1;
                continue;
            }
        }
        positionals.push(arg);
        i += 1;
    }
    (target_dir, positionals)
}

fn is_explicit_dir_dest(dest: &str) -> bool {
    dest.ends_with('/')
        || dest.ends_with('\\')
        || matches!(dest, "." | "..")
        || dest.ends_with("/.")
        || dest.ends_with("/..")
        || dest.ends_with("\\.")
        || dest.ends_with("\\..")
}

fn join_dir_dest(dir: &str, name: &str) -> String {
    let prefix = dir.trim_end_matches(['/', '\\']);
    if prefix.is_empty() {
        if dir.starts_with('/') {
            format!("/{name}")
        } else {
            name.to_owned()
        }
    } else if prefix == "." {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

/// Returns `(dest, src)` pairs for a `cp`/`mv`/`ln`/`install` command that
/// has a single source and an ambiguous destination (no
/// `-t`/`--target-directory`, no trailing path separator, and not `.` or
/// `..`). Callers with filesystem access can check whether `dest` is an
/// existing directory and also judge `dest/basename(src)`. None for `ln -T`
/// and `install -T`, which never put the source in a directory, nor for
/// `install -d`, which makes directories.
pub fn copy_move_pairs(cmd: &SimpleCommand) -> Vec<(&str, &str)> {
    let program = cmd.program.as_str();
    if !matches!(program, "cp" | "mv" | "ln" | "install") {
        return Vec::new();
    }
    if matches!(program, "ln" | "install") && has_option(program, &cmd.args, "T", &["--no-target-directory"]) {
        return Vec::new();
    }
    if program == "install" && has_option(program, &cmd.args, "d", &["--directory"]) {
        return Vec::new();
    }
    let (target_dir, positionals) = copy_operands(program, &cmd.args);
    if target_dir.is_some() {
        return Vec::new();
    }
    if let Some((&dest, sources)) = positionals.split_last() {
        if sources.len() == 1 && !is_explicit_dir_dest(dest) {
            return vec![(dest, sources[0])];
        }
    }
    Vec::new()
}

/// Expands ambiguous single-source `cp`/`mv`/`ln`/`install` destinations
/// that resolve to an existing directory on disk (`is_dir(dest)` is true),
/// appending `dest/basename(src)` to each matching command's
/// `write_targets`.
///
/// `is_dir` is asked about `dest` as it reads from each directory the
/// command may run in (`SimpleCommand::each_place`). Where `dest` named a
/// tree (`mv a dest`, `cp -r a dest`), the tree is `dest/basename(src)`
/// instead: `cp -r assets src` writes beneath `src/assets` and leaves the
/// rest of `src` alone.
pub fn expand_copy_move_dir_targets(commands: &mut [SimpleCommand], is_dir: impl Fn(&str) -> bool) {
    for cmd in commands {
        let extras: Vec<(String, String)> = copy_move_pairs(cmd)
            .into_iter()
            .filter(|(dest, _)| {
                let mut any = false;
                cmd.each_place(dest, |placed| any = any || is_dir(placed));
                any
            })
            .filter_map(|(dest, src)| {
                let name = basename(src);
                (!name.is_empty()).then(|| (dest.to_owned(), join_dir_dest(dest, name)))
            })
            .collect();
        if extras.is_empty() {
            continue;
        }
        for (dest, target) in extras {
            if let Some(at) = cmd.write_trees.iter().position(|t| *t == dest) {
                cmd.write_trees.remove(at);
                push_write_target(&mut cmd.write_trees, target.clone());
            }
            push_write_target(&mut cmd.write_targets, target);
        }
        dedup_paths(&mut cmd.write_trees);
        dedup_paths(&mut cmd.write_targets);
    }
}

fn extract_ps_write_targets(args: &[String], out: &mut Vec<String>) {
    let mut explicit_path = false;
    let mut first_pos: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if first_pos.is_none() {
                first_pos = args.get(i + 1).map(String::as_str);
            }
            break;
        }
        if let Some(rest) = arg.strip_prefix('-') {
            let (flag, attached) = match rest.split_once(':') {
                Some((f, v)) => (f, Some(v)),
                None => (rest, None),
            };
            if flag.eq_ignore_ascii_case("path")
                || flag.eq_ignore_ascii_case("literalpath")
                || flag.eq_ignore_ascii_case("filepath")
            {
                explicit_path = true;
                if let Some(val) = attached {
                    push_write_target(out, val.to_owned());
                } else if let Some(val) = args.get(i + 1) {
                    push_write_target(out, val.clone());
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            let takes_val = attached.is_none()
                && (flag.eq_ignore_ascii_case("value")
                    || flag.eq_ignore_ascii_case("encoding")
                    || flag.eq_ignore_ascii_case("filter")
                    || flag.eq_ignore_ascii_case("include")
                    || flag.eq_ignore_ascii_case("exclude")
                    || flag.eq_ignore_ascii_case("credential")
                    || flag.eq_ignore_ascii_case("delimiter")
                    || flag.eq_ignore_ascii_case("stream")
                    || flag.eq_ignore_ascii_case("width")
                    || flag.eq_ignore_ascii_case("inputobject"));
            i += if takes_val { 2 } else { 1 };
            continue;
        }
        if first_pos.is_none() {
            first_pos = Some(arg);
        }
        i += 1;
    }
    if !explicit_path {
        if let Some(p) = first_pos {
            push_write_target(out, p.to_owned());
        }
    }
}

/// True when one of `args` before `--` is one of the long options `long`, in
/// full or by its start (`rm --recurs`), or a cluster of short options with
/// one of `short` in it. (A value that is the next word, `-o -d`, is read
/// as an option.)
fn has_option(program: &str, args: &[String], short: &str, long: &[&str]) -> bool {
    let valued = copy_value_letters(program);
    args.iter().take_while(|a| *a != "--").any(|a| {
        if a.starts_with("--") {
            starts_long_option(long, a)
        } else {
            a.len() > 1 && a.starts_with('-') && a[1..].chars().take_while(|c| !valued.contains(*c)).any(|c| short.contains(c))
        }
    })
}

/// A write target that is a tree when it names a directory.
fn push_write_tree(out: &mut Vec<String>, trees: &mut Vec<String>, target: String) {
    push_write_target(trees, target.clone());
    push_write_target(out, target);
}

/// `git <options> <subcommand> <args>`: the subcommand, its arguments, and
/// the directory of `-C` (each one read from the one before).
fn git_subcommand(args: &[String]) -> Option<(&str, &[String], String)> {
    let mut dir = String::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-C" => {
                let next = args.get(i + 1)?;
                dir = if dir.is_empty() || next.starts_with('/') { next.clone() } else { join_dir_dest(&dir, next) };
                i += 2;
            }
            "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path" | "--config-env" | "--super-prefix" => {
                i += 2
            }
            _ if arg.starts_with('-') => i += 1,
            _ => return Some((arg, &args[i + 1..], dir)),
        }
    }
    None
}

/// A path of `git -C <dir> ...`, as the shell's directory reads it.
fn in_git_dir(dir: &str, path: &str) -> String {
    if dir.is_empty() || path.starts_with('/') {
        path.to_owned()
    } else {
        join_dir_dest(dir, path)
    }
}

/// False for `git restore --staged <paths>` (also `-S`), which changes the
/// index and leaves the files alone; true with `--worktree` (`-W`) as well,
/// or with neither, where the files are written. The last of
/// `--[no-]staged` and `--[no-]worktree` counts. Where the words could be
/// read either way the answer is true: `--staged` counts only in full, and
/// any abbreviation of `--worktree` or `--no-staged` counts.
fn restore_writes_files(args: &[String]) -> bool {
    let (mut staged, mut worktree) = (false, None);
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg.starts_with("--") {
            match arg {
                "--staged" => staged = true,
                "--no-worktree" => worktree = Some(false),
                _ if arg.starts_with("--no-s") => staged = false,
                _ if arg.len() >= 3 && "--worktree".starts_with(arg) => worktree = Some(true),
                _ => {}
            }
            // An option that takes a value, also abbreviated (`--sou HEAD`).
            let valued = ["--source", "--pathspec-from-file", "--conflict", "--unified", "--inter-hunk-context"];
            if !arg.contains('=') && arg.len() >= 4 && valued.iter().any(|v| v.starts_with(arg)) {
                i += 1;
            }
        } else if arg.len() > 1 && arg.starts_with('-') {
            let cluster = &arg[1..];
            for (at, c) in cluster.char_indices() {
                match c {
                    'S' => staged = true,
                    'W' => worktree = Some(true),
                    // `-s <tree>`, `-U <n>`: the rest of the word, or the next.
                    's' | 'U' => {
                        if at + 1 == cluster.len() {
                            i += 1;
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }
    worktree.unwrap_or(!staged)
}

/// What `git rm`, `git mv`, `git checkout`, `git restore` and `git clean`
/// name. A pathspec that is not one path (`.`, `:/`, a glob) is not
/// followed, and neither is what a command rewrites without naming it
/// (`git checkout <branch>`, `git reset --hard`, `git stash`, `git apply`),
/// nor the one operand of `git checkout <name>`. `git restore --staged`
/// and `git rm --cached` change the index only and name no file they
/// write.
fn extract_git_write_targets(args: &[String], out: &mut Vec<String>, trees: &mut Vec<String>) {
    let Some((sub, rest, dir)) = git_subcommand(args) else { return };
    let one_path = |p: &str| !p.is_empty() && !matches!(p, "." | "./" | "..") && !p.starts_with(':') && !p.contains(['*', '?', '[']);
    // The plain operands before and after `--`.
    let split = |val_short: &str, val_long: &[&str]| -> (Vec<&str>, Vec<&str>) {
        let (mut before, mut after) = (Vec::new(), Vec::new());
        let mut seen_dd = false;
        let mut i = 0;
        while i < rest.len() {
            let arg = rest[i].as_str();
            if seen_dd {
                after.push(arg);
            } else if arg == "--" {
                seen_dd = true;
            } else if arg.starts_with("--") {
                if !arg.contains('=') && val_long.contains(&arg) {
                    i += 1;
                }
            } else if arg.len() > 1 && arg.starts_with('-') {
                // The value is the rest of the word, or else the next one.
                if arg.find(|c| val_short.contains(c)).is_some_and(|at| at + 1 == arg.len()) {
                    i += 1;
                }
            } else {
                before.push(arg);
            }
            i += 1;
        }
        (before, after)
    };
    match sub {
        "rm" | "clean" => {
            // `git rm --cached` takes the paths out of the index and leaves
            // the files. Only the option in full turns that on; the last of
            // `--cached` and `--no-cached` wins, and git takes the negation
            // by any start (`--no-cach`), which turns it off.
            let cached = rest.iter().take_while(|a| *a != "--").fold(false, |cached, a| match a.as_str() {
                "--cached" => true,
                a if a.len() >= 5 && "--no-cached".starts_with(a) => false,
                _ => cached,
            });
            if sub == "rm" && cached {
                return;
            }
            let (before, after) = split("e", &["--exclude", "--pathspec-from-file"]);
            for p in before.into_iter().chain(after).filter(|p| one_path(p)) {
                push_write_tree(out, trees, in_git_dir(&dir, p));
            }
        }
        "restore" => {
            if !restore_writes_files(rest) {
                return;
            }
            let (before, after) = split("s", &["--source", "--pathspec-from-file", "--conflict", "--unified", "--inter-hunk-context"]);
            for p in before.into_iter().chain(after).filter(|p| one_path(p)) {
                push_write_tree(out, trees, in_git_dir(&dir, p));
            }
        }
        "checkout" => {
            let (before, after) = split("bB", &["--orphan", "--conflict", "--pathspec-from-file", "--unified", "--inter-hunk-context"]);
            let dashed = !after.is_empty();
            for p in after.into_iter().filter(|p| one_path(p)) {
                push_write_tree(out, trees, in_git_dir(&dir, p));
            }
            // Without `--`, the first operand is a branch or a commit and
            // the rest are paths. One operand alone is a branch or a
            // file, and the line does not say which: it is not followed
            // (`git checkout docs/update` is not a write to `docs/`).
            // With `--ours` or `--theirs` git takes no branch or commit,
            // so every operand is a path (`git checkout --theirs a.lock`).
            // git takes them by any unique start: `--ou` (`--orphan` and
            // `--overlay` share `--o`) and `--th` (`--track`: `--t`).
            let stage = rest.iter().take_while(|a| *a != "--").any(|a| {
                let a = a.as_str();
                matches!(a, "-2" | "-3") || (a.len() >= 4 && ("--ours".starts_with(a) || "--theirs".starts_with(a)))
            });
            if !dashed {
                for p in before.into_iter().skip(usize::from(!stage)).filter(|p| one_path(p)) {
                    push_write_tree(out, trees, in_git_dir(&dir, p));
                }
            }
        }
        "mv" => {
            let (before, after) = split("", &[]);
            let operands: Vec<&str> = before.into_iter().chain(after).collect();
            if let Some((&dest, sources)) = operands.split_last() {
                for &src in sources.iter().filter(|p| one_path(p)) {
                    push_write_tree(out, trees, in_git_dir(&dir, src));
                    let name = basename(src);
                    if !name.is_empty() && (sources.len() > 1 || is_explicit_dir_dest(dest)) {
                        push_write_tree(out, trees, in_git_dir(&dir, &join_dir_dest(dest, name)));
                    }
                }
                if !sources.is_empty() && one_path(dest) {
                    push_write_tree(out, trees, in_git_dir(&dir, dest));
                }
            }
        }
        _ => {}
    }
}

/// The file a URL is saved as by `curl -O` and by `wget`: its last path
/// segment, when it has one.
fn url_file_name(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = rest.split(['?', '#']).next().unwrap_or(rest);
    let (_, name) = path.rsplit_once('/')?;
    (!name.is_empty()).then_some(name)
}

/// True when a word of wget may turn `--spider` off: any start of
/// `--no-spider` (getopt_long takes one that is unique, and one that is
/// not makes wget stop), or `--spider` (or a start of it) given a value.
/// Only `--spider` in full turns it on.
fn wget_spider_off(arg: &str) -> bool {
    match arg.split_once('=') {
        Some((option, _)) => option.len() >= 5 && ("--spider".starts_with(option) || "--no-spider".starts_with(option)),
        None => arg.len() >= 5 && "--no-spider".starts_with(arg),
    }
}

/// `--output-document` or `--directory-prefix` in full: wget takes a long
/// option by any start no other option has (`--output-file` and
/// `--directories` here). curl does not.
fn full_wget_option(option: &str) -> &str {
    if option.len() >= "--output-d".len() && "--output-document".starts_with(option) {
        "--output-document"
    } else if option.len() >= "--directory".len() && "--directory-prefix".starts_with(option) {
        "--directory-prefix"
    } else {
        option
    }
}

/// `curl -o file`, `curl -O url`, `wget -O file`, `wget url`. `wget
/// --spider` checks that a page is there and saves nothing, unless it
/// recurses (`-r`, `-m`) or fetches what a page needs (`-p`): then it
/// saves the pages it follows links in.
fn extract_download_targets(program: &str, args: &[String], out: &mut Vec<String>) {
    let curl = program == "curl";
    // Options that take a value, so that the value is not read as a URL.
    let val_short = if curl { "AbcCdDeEFHKmPQrtTuUwxXyYz" } else { "aABDeiIloQRtTUwX" };
    let mut dir: Option<&str> = None;
    let mut named: Vec<&str> = Vec::new();
    let mut remote_names = !curl;
    let (mut spider, mut recursive) = (false, false);
    let mut urls: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = args.get(i + 1).map(String::as_str);
        if let Some((option, value)) = arg.split_once('=').filter(|(o, _)| o.starts_with("--")) {
            match if curl { option } else { full_wget_option(option) } {
                "--output" | "--output-document" => named.push(value),
                "--output-dir" | "--directory-prefix" => dir = Some(value),
                _ if !curl && option.len() >= 4 && "--execute".starts_with(option) => recursive = true,
                _ if !curl && option.len() >= 4 && "--page-requisites".starts_with(option) => recursive = true,
                _ if !curl && wget_spider_off(arg) => spider = false,
                _ => {}
            }
            i += 1;
        } else if arg.starts_with("--") {
            let arg = if curl { arg } else { full_wget_option(arg) };
            match arg {
                "--output" | "--output-document" => named.extend(next),
                "--output-dir" | "--directory-prefix" => dir = next,
                "--remote-name" | "--remote-name-all" => remote_names = true,
                "--spider" if !curl => spider = true,
                _ if !curl && wget_spider_off(arg) => spider = false,
                // Also abbreviated; `--execute` runs a wgetrc command, which
                // may turn recursion on.
                _ if !curl
                    && arg.len() >= 4
                    && ["--recursive", "--mirror", "--execute", "--page-requisites"].iter().any(|o| o.starts_with(arg)) =>
                {
                    recursive = true
                }
                _ => {}
            }
            let takes = matches!(
                arg,
                "--output" | "--output-document" | "--output-dir" | "--directory-prefix" | "--data" | "--data-raw"
                    | "--data-binary" | "--data-urlencode" | "--header" | "--user" | "--user-agent" | "--request"
                    | "--form" | "--cookie" | "--cookie-jar" | "--referer" | "--proxy" | "--max-time"
                    | "--connect-timeout" | "--retry" | "--cacert" | "--cert" | "--key" | "--range" | "--write-out"
                    | "--url" | "--config" | "--upload-file" | "--post-data" | "--post-file" | "--tries"
                    | "--timeout" | "--wait" | "--input-file" | "--append-output" | "--output-file"
            );
            i += if takes { 2 } else { 1 };
        } else if arg.len() > 1 && arg.starts_with('-') {
            let cluster = &arg[1..];
            let mut took = false;
            for (at, c) in cluster.char_indices() {
                let attached = &cluster[at + c.len_utf8()..];
                let value = if attached.is_empty() { next } else { Some(attached) };
                let output = if curl { c == 'o' } else { c == 'O' };
                if output {
                    named.extend(value);
                    took = attached.is_empty();
                    break;
                }
                if !curl && c == 'P' {
                    dir = value;
                    took = attached.is_empty();
                    break;
                }
                if curl && c == 'O' {
                    remote_names = true;
                } else if !curl && c == 'n' {
                    // `-nc`, `-nd`, `-nv`: one option of two letters.
                    break;
                } else if !curl && matches!(c, 'r' | 'm' | 'p') {
                    recursive = true;
                } else if val_short.contains(c) {
                    recursive |= !curl && c == 'e';
                    took = attached.is_empty();
                    break;
                }
            }
            i += if took { 2 } else { 1 };
        } else {
            urls.push(arg);
            i += 1;
        }
    }
    let place = |name: &str| match dir {
        Some(dir) if !name.starts_with('/') => join_dir_dest(dir, name),
        _ => name.to_owned(),
    };
    if !named.is_empty() {
        for name in named {
            push_write_target(out, if curl { place(name) } else { name.to_owned() });
        }
    } else if remote_names && !(spider && !recursive) {
        for name in urls.iter().filter_map(|url| url_file_name(url)) {
            push_write_target(out, place(name));
        }
    }
}

/// `perl -pi -e '...' files`, `ruby -i -pe '...' files`: the files, when
/// an option cluster has `i` in it and the code is given with `-e`.
fn extract_in_place_targets(args: &[String], out: &mut Vec<String>) {
    let mut in_place = false;
    let mut code = false;
    let mut files: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            files.extend(args[i + 1..].iter().map(String::as_str));
            break;
        }
        if arg.len() > 1 && arg.starts_with('-') && !arg.starts_with("--") {
            let cluster = &arg.as_bytes()[1..];
            let digits = |from: usize, ok: fn(&u8) -> bool| from + cluster[from..].iter().take_while(|c| ok(c)).count();
            let octal = |c: &u8| matches!(c, b'0'..=b'7');
            let mut skip = false;
            let mut at = 0;
            while at < cluster.len() {
                let c = cluster[at];
                at += 1;
                match c {
                    // What follows `i` in the word is the backup suffix.
                    b'i' => {
                        in_place = true;
                        break;
                    }
                    b'e' | b'E' => {
                        code = true;
                        skip = at == cluster.len();
                        break;
                    }
                    // `-l[octal]` (ruby's `-l` takes nothing), and
                    // `-0[octal]` or `-0x[hex]`: digits, then more options
                    // (`-lpi`, `-0777pi`, `-00pe`).
                    b'l' => at = digits(at, octal),
                    b'0' if matches!(cluster.get(at), Some(b'x' | b'X')) => at = digits(at + 1, u8::is_ascii_hexdigit),
                    b'0' => at = digits(at, octal),
                    // Options with a value: the rest of the word, or the next.
                    b'I' | b'M' | b'm' | b'r' | b'C' | b'F' | b'x' | b'D' | b'd' | b'V' => break,
                    _ => {}
                }
            }
            i += if skip { 2 } else { 1 };
            continue;
        }
        if !arg.starts_with("--") {
            files.push(arg);
        }
        i += 1;
    }
    if in_place && code {
        for f in files {
            push_write_target(out, f.to_owned());
        }
    }
}

/// `find <paths> ... -delete`, and `-exec rm`: the paths it starts from
/// (`.` when it names none), as trees, when nothing narrows what it finds.
/// With a test of the name (`-name '*.pyc'`) what it removes is not known
/// from the line: it is not followed. `.` is where the command runs: the
/// whole repository at its root, which no rule names, and `migrations`
/// after `cd migrations`.
fn extract_find_targets(args: &[String], out: &mut Vec<String>, trees: &mut Vec<String>) {
    let mut starts: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .skip_while(|a| matches!(*a, "-H" | "-L" | "-P"))
        .take_while(|a| !a.starts_with('-') && !matches!(*a, "(" | "!" | ")"))
        .collect();
    if starts.is_empty() {
        starts.push(".");
    }
    let removes = args.iter().enumerate().any(|(i, a)| {
        a == "-delete"
            || (matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                && args.get(i + 1).is_some_and(|p| matches!(basename(p), "rm" | "unlink" | "shred" | "truncate")))
    });
    let narrowed = args.iter().any(|a| {
        matches!(
            a.as_str(),
            "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename" | "-regex" | "-iregex" | "-lname"
                | "-ilname" | "-newer" | "-mtime" | "-mmin" | "-size" | "-empty" | "-user" | "-group" | "-perm"
                | "-atime" | "-amin" | "-ctime" | "-cmin" | "-inum" | "-samefile" | "-links" | "-maxdepth"
        )
    });
    if removes && !narrowed {
        for start in starts {
            push_write_tree(out, trees, start.to_owned());
        }
    }
}

fn extract_command_write_targets(program: &str, args: &[String], out: &mut Vec<String>, trees: &mut Vec<String>) {
    if program.eq_ignore_ascii_case("set-content")
        || program.eq_ignore_ascii_case("out-file")
        || program.eq_ignore_ascii_case("add-content")
    {
        extract_ps_write_targets(args, out);
        return;
    }
    match program {
        "tee" => extract_positional_targets(args, "", &[], out),
        "rm" | "unlink" => {
            let before = out.len();
            extract_positional_targets(args, "", &[], out);
            // `rm -r dir` removes what is beneath `dir`.
            if program == "rm" && has_option(program, args, "rR", &["--recursive"]) {
                for target in &out[before..] {
                    push_write_target(trees, target.clone());
                }
            }
        }
        "touch" => extract_positional_targets(args, "drt", &["--date", "--reference"], out),
        "truncate" => extract_positional_targets(args, "sr", &["--size", "--reference"], out),
        "dd" => {
            for arg in args {
                if let Some(path) = arg.strip_prefix("of=") {
                    push_write_target(out, path.to_owned());
                }
            }
        }
        "cp" | "mv" | "ln" | "install" => {
            let (target_dir, positionals) = copy_operands(program, args);
            let moves = program == "mv";
            // What is put at the destination is a tree when a directory
            // is moved or copied there.
            let tree = moves || (program == "cp" && has_option(program, args, "rRa", &["--recursive", "--archive"]));
            // `install -d a b` makes directories and writes no file.
            if program == "install" && has_option(program, args, "d", &["--directory"]) {
                return;
            }
            let mut put = |out: &mut Vec<String>, target: String| {
                if tree {
                    push_write_target(trees, target.clone());
                }
                push_write_target(out, target);
            };
            if let Some(dir) = target_dir {
                if positionals.is_empty() {
                    push_write_target(out, dir.to_owned());
                } else {
                    for src in positionals {
                        if moves {
                            put(out, src.to_owned());
                        }
                        let name = basename(src);
                        if !name.is_empty() {
                            put(out, join_dir_dest(dir, name));
                        }
                    }
                }
            } else if let Some((&dest, sources)) = positionals.split_last() {
                if !sources.is_empty() {
                    if moves {
                        for &src in sources {
                            put(out, src.to_owned());
                        }
                    }
                    if is_explicit_dir_dest(dest) || sources.len() > 1 {
                        for &src in sources {
                            let name = basename(src);
                            if !name.is_empty() {
                                put(out, join_dir_dest(dest, name));
                            }
                        }
                        push_write_target(out, dest.to_owned());
                    } else {
                        put(out, dest.to_owned());
                    }
                } else if program == "ln" {
                    // `ln -s ../shared/config.json` makes `config.json` here.
                    let name = basename(dest);
                    if !name.is_empty() {
                        push_write_target(out, name.to_owned());
                    }
                }
            }
        }
        "git" => extract_git_write_targets(args, out, trees),
        "curl" | "wget" => extract_download_targets(program, args, out),
        "perl" | "ruby" => extract_in_place_targets(args, out),
        "find" => extract_find_targets(args, out, trees),
        "sed" => {
            let mut in_place = false;
            let mut has_explicit_script = false;
            let mut after_dd = false;
            let mut positionals: Vec<&str> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                let arg = args[i].as_str();
                if !after_dd {
                    if arg == "--" {
                        after_dd = true;
                        i += 1;
                        continue;
                    }
                    let full = full_long_option("sed", &[], arg);
                    let arg = full.as_ref();
                    if arg == "--in-place" || arg.starts_with("--in-place=") {
                        in_place = true;
                        i += 1;
                        continue;
                    }
                    if arg == "--expression" || arg == "--file" {
                        has_explicit_script = true;
                        i += 2;
                        continue;
                    }
                    if arg.starts_with("--expression=") || arg.starts_with("--file=") {
                        has_explicit_script = true;
                        i += 1;
                        continue;
                    }
                    if arg.starts_with("--") {
                        i += 1;
                        continue;
                    }
                    if arg == "-i" {
                        in_place = true;
                        // BSD/macOS `sed -i '' 's/a/b/' file`: skip the empty backup suffix.
                        if args.get(i + 1).is_some_and(String::is_empty) {
                            i += 2;
                        } else {
                            i += 1;
                        }
                        continue;
                    }
                    if arg.len() > 1 && arg.starts_with('-') {
                        let cluster = &arg[1..];
                        let mut skip_next = false;
                        let chars_count = cluster.chars().count();
                        for (idx, c) in cluster.chars().enumerate() {
                            match c {
                                'i' => {
                                    in_place = true;
                                    // Anything following `i` in the same word is the backup suffix.
                                    break;
                                }
                                'e' | 'f' => {
                                    has_explicit_script = true;
                                    if idx + 1 == chars_count {
                                        skip_next = true;
                                    }
                                    break;
                                }
                                _ => {}
                            }
                        }
                        i += if skip_next { 2 } else { 1 };
                        continue;
                    }
                }
                positionals.push(arg);
                i += 1;
            }
            if in_place {
                let files = if has_explicit_script {
                    &positionals[..]
                } else {
                    positionals.get(1..).unwrap_or(&[])
                };
                for f in files {
                    push_write_target(out, (*f).to_owned());
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Wrappers: shells, launchers, eval, find -exec
// ---------------------------------------------------------------------------

/// A command of its own among a wrapper's arguments.
struct Range {
    start: usize,
    end: usize,
    /// The environment assignments the wrapper gives it.
    env: Vec<(String, String)>,
    /// The directory the wrapper starts it in (`env -C dir`, `sudo -D
    /// dir`).
    chdir: Option<Move>,
    /// One of two readings of the words, kept so that nothing read before
    /// is missed (`env -a npm i` runs `i` where `-a` takes a value, and
    /// 0.3.0 read `npm i`): the command may not run.
    maybe: bool,
}

impl Range {
    fn new(start: usize, end: usize, env: Vec<(String, String)>) -> Range {
        Range { start, end, env, chdir: None, maybe: false }
    }
}

/// A command waiting in `Frame::finish`: start, end, environment, whether
/// it may not run, and where a launcher started it when that is not where
/// the line is.
type Queued = (usize, usize, Vec<(String, String)>, bool, Option<Vec<Place>>);

/// Where a command runs that a launcher starts: where the launcher runs
/// (`places`, or the scope's `scope` when the line put it nowhere else),
/// and, with `chdir`, in that directory too. The launcher's own directory
/// stays among the places, as it was read before a launcher's directory
/// was followed, so that nothing judged from there is missed.
fn launched_places(places: &Option<Vec<Place>>, scope: &Option<Box<DirState>>, chdir: Option<&Move>) -> Option<Vec<Place>> {
    let Some(to) = chdir else { return places.clone() };
    let base = match (places, scope) {
        (Some(places), _) => places.clone(),
        (None, Some(scope)) => scope.at.clone(),
        (None, None) => vec![Some(Rc::from(""))],
    };
    let mut at = base.clone();
    for place in &base {
        add_place(&mut at, to.from(place));
    }
    Some(at)
}

enum Unwrap {
    None,
    /// Ranges of the argument list that are commands of their own, each with
    /// the environment assignments the wrapper gives it.
    Wrapped(Vec<Range>),
    /// A script to lex one level deeper.
    Script { script: String, pipefail: bool },
    /// Both, where two programs of one name read the same words in two
    /// ways (`script` of util-linux and of BSD).
    Mixed { script: String, ranges: Vec<Range> },
    /// A shell that reads its script from standard input.
    Stdin { pipefail: bool },
    /// What it runs is not followed (`alias n=npm`, `pwsh
    /// -EncodedCommand ...`): the line is opaque.
    Opaque(Opaque),
}

/// Shells that read a POSIX script: `sh -c 'script'`, or one on standard
/// input.
const SHELLS: [&str; 16] = [
    "ash", "bash", "dash", "hush", "ksh", "ksh93", "loksh", "mksh", "oksh", "pdksh", "posh", "rbash", "rksh", "sh",
    "yash", "zsh",
];

/// How a shell of `OTHER_SHELLS` writes its options.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OptionStyle {
    /// `-ic 'script'`, `--command 'script'`, `--command='script'`.
    Getopt,
    /// csh: flags one letter at a time, and `-c` takes the script from the
    /// next argument (`csh -cf 'script'`).
    Letters,
    /// Go flags: one option a word, with one dash or two (`-c code`, `-rc
    /// path`).
    Words,
}

/// A shell with a syntax of its own.
struct OtherShell {
    name: &'static str,
    style: OptionStyle,
    /// Short options whose value is a script.
    script_short: &'static str,
    /// Long options whose value is a script.
    script_long: &'static [&'static str],
    /// The other short options that take a value.
    val_short: &'static str,
    /// The other long options that take a separate value.
    val_long: &'static [&'static str],
}

/// Shells that do not read POSIX scripts. Their script is lexed as one all
/// the same: a command is mostly still a program and its words, and `;`,
/// `|`, `&&` and a newline still end one, so a rule about a program sees
/// `fish -c 'npm install'`. The reading is not complete (`if $x { npm i }`
/// in nu, `$[npm i]` in xonsh), so a line with such a script is opaque
/// (`Opaque::Syntax`) and `on_opaque` decides about the rest.
const OTHER_SHELLS: &[OtherShell] = &[
    OtherShell {
        name: "csh",
        style: OptionStyle::Letters,
        script_short: "c",
        script_long: &[],
        val_short: "",
        val_long: &[],
    },
    OtherShell {
        name: "elvish",
        style: OptionStyle::Words,
        script_short: "",
        script_long: &["--c"],
        val_short: "",
        val_long: &["--cpuprofile", "--db", "--deprecation-level", "--log", "--port", "--rc", "--sock"],
    },
    OtherShell {
        name: "fish",
        style: OptionStyle::Getopt,
        script_short: "cC",
        script_long: &["--command", "--init-command"],
        val_short: "dfop",
        val_long: &["--debug", "--debug-output", "--features", "--profile", "--profile-startup"],
    },
    OtherShell {
        name: "nu",
        style: OptionStyle::Getopt,
        script_short: "ce",
        script_long: &["--commands", "--execute"],
        val_short: "Im",
        val_long: &[
            "--config",
            "--env-config",
            "--error-style",
            "--experimental-options",
            "--include-path",
            "--log-exclude",
            "--log-include",
            "--log-level",
            "--log-target",
            "--plugin-config",
            "--plugins",
            "--table-mode",
            "--testbin",
        ],
    },
    OtherShell {
        name: "tcsh",
        style: OptionStyle::Letters,
        script_short: "c",
        script_long: &[],
        val_short: "",
        val_long: &[],
    },
    OtherShell {
        name: "xonsh",
        style: OptionStyle::Getopt,
        script_short: "c",
        script_long: &[],
        val_short: "D",
        val_long: &["--rc", "--shell-type", "--timings"],
    },
];

fn other_shell(program: &str) -> Option<&'static OtherShell> {
    OTHER_SHELLS.iter().find(|s| s.name == program)
}

struct Launcher {
    name: &'static str,
    /// Short options that take a value.
    val_short: &'static str,
    /// Long options that take a separate value.
    val_long: &'static [&'static str],
    /// Positional arguments before the command (`timeout 5 cmd`).
    positional: usize,
    /// Accepts `NAME=value` before the command.
    assigns: bool,
}

const fn launcher(
    name: &'static str,
    val_short: &'static str,
    val_long: &'static [&'static str],
    positional: usize,
    assigns: bool,
) -> Launcher {
    Launcher { name, val_short, val_long, positional, assigns }
}

const LAUNCHERS: &[Launcher] = &[
    // fish: `cmd; and npm i`, `cmd; or npm i`, `not npm i`. No POSIX shell
    // has a command of these names.
    launcher("and", "", &[], 0, false),
    launcher("builtin", "", &[], 0, false),
    // `busybox sh -c ...`, `busybox env ...`: the applet is the command.
    launcher("busybox", "", &[], 0, false),
    launcher("caffeinate", "tw", &[], 0, false),
    launcher("chronic", "", &[], 0, false),
    launcher("chroot", "", &["--userspec", "--groups"], 1, false),
    launcher("chrt", "TPD", &["--sched-runtime", "--sched-period", "--sched-deadline"], 0, false),
    launcher("command", "", &[], 0, false),
    launcher("coproc", "", &[], 0, false),
    launcher("doas", "uC", &[], 0, false),
    launcher("env", "auC", &["--argv0", "--unset", "--chdir", "--env0-from"], 0, true),
    launcher("exec", "a", &[], 0, false),
    launcher("fakeroot", "lisb", &["--lib", "--faked"], 0, false),
    launcher("flock", "wE", &["--timeout", "--wait", "--conflict-exit-code", "--start", "--length"], 1, false),
    // The names util-linux links to `setarch` (`i386`, `x86_64`,
    // `linux64`, `uname26`, `ppc64`, ...), which then takes no
    // architecture: `x86_64 [options] command`. None of its options takes
    // a value.
    launcher("i386", "", &[], 0, false),
    launcher("ia64", "", &[], 0, false),
    launcher("ionice", "cn", &["--class", "--classdata"], 0, false),
    launcher("linux32", "", &[], 0, false),
    launcher("linux64", "", &[], 0, false),
    launcher(
        "ltrace",
        "aADeFlnopsuwx",
        &["--align", "--config", "--debug", "--indent", "--library", "--max-depth", "--output", "--where"],
        0,
        false,
    ),
    launcher("mips", "", &[], 0, false),
    launcher("mips32", "", &[], 0, false),
    launcher("mips64", "", &[], 0, false),
    launcher("nice", "n", &["--adjustment"], 0, false),
    // zsh's precommand modifiers.
    launcher("nocorrect", "", &[], 0, false),
    launcher("noglob", "", &[], 0, false),
    launcher("nohup", "", &[], 0, false),
    launcher("not", "", &[], 0, false),
    launcher("nsenter", "tSG", &["--target", "--setuid", "--setgid"], 0, false),
    launcher("or", "", &[], 0, false),
    launcher("parisc", "", &[], 0, false),
    launcher("parisc32", "", &[], 0, false),
    launcher("parisc64", "", &[], 0, false),
    launcher("pkexec", "", &["--user"], 0, false),
    launcher("ppc", "", &[], 0, false),
    launcher("ppc32", "", &[], 0, false),
    launcher("ppc64", "", &[], 0, false),
    launcher("prlimit", "op", &["--output", "--pid"], 0, false),
    launcher(
        "run0",
        "ugD",
        &[
            "--area",
            "--background",
            "--chdir",
            "--description",
            "--group",
            "--lightweight",
            "--machine",
            "--nice",
            "--property",
            "--setenv",
            "--shell-prompt-prefix",
            "--slice",
            "--unit",
            "--user",
        ],
        0,
        false,
    ),
    launcher(
        "runuser",
        "ugGsw",
        &["--user", "--group", "--supp-group", "--shell", "--whitelist-environment"],
        0,
        false,
    ),
    launcher("s390", "", &[], 0, false),
    launcher("s390x", "", &[], 0, false),
    launcher(
        "setpriv",
        "",
        &[
            "--ambient-caps",
            "--apparmor-profile",
            "--bounding-set",
            "--egid",
            "--euid",
            "--groups",
            "--inh-caps",
            "--landlock-access",
            "--landlock-rule",
            "--pdeathsig",
            "--ptracer",
            "--regid",
            "--reuid",
            "--rgid",
            "--ruid",
            "--seccomp-filter",
            "--securebits",
            "--selinux-label",
        ],
        0,
        false,
    ),
    launcher("setsid", "", &[], 0, false),
    launcher("sparc", "", &[], 0, false),
    launcher("sparc32", "", &[], 0, false),
    launcher("sparc32bash", "", &[], 0, false),
    launcher("sparc64", "", &[], 0, false),
    launcher("stdbuf", "ioe", &["--input", "--output", "--error"], 0, false),
    launcher(
        "strace",
        "abeEIoOpPsSuUX",
        &[
            "--abbrev",
            "--attach",
            "--columns",
            "--const-print-style",
            "--detach-on",
            "--env",
            "--fault",
            "--inject",
            "--interruptible",
            "--kvm",
            "--output",
            "--raw",
            "--read",
            "--signal",
            "--stack-trace-frame-limit",
            "--status",
            "--string-limit",
            "--summary-columns",
            "--summary-sort-by",
            "--summary-syscall-overhead",
            "--syscall-limit",
            "--trace",
            "--trace-fds",
            "--trace-path",
            "--user",
            "--verbose",
            "--write",
        ],
        0,
        false,
    ),
    launcher(
        "sudo",
        "ughpCDRrtTU",
        &["--user", "--group", "--host", "--prompt", "--chdir", "--chroot", "--role", "--type", "--other-user", "--close-from", "--command-timeout"],
        0,
        true,
    ),
    launcher(
        "systemd-run",
        "HMCupE",
        &[
            "--host",
            "--machine",
            "--capsule",
            "--unit",
            "--property",
            "--description",
            "--slice",
            "--expand-environment",
            "--service-type",
            "--uid",
            "--gid",
            "--nice",
            "--working-directory",
            "--root-directory",
            "--setenv",
            "--output",
            "--json",
            "--job-mode",
            "--background",
            "--path-property",
            "--socket-property",
            "--timer-property",
            "--on-active",
            "--on-boot",
            "--on-startup",
            "--on-unit-active",
            "--on-unit-inactive",
            "--on-calendar",
        ],
        0,
        false,
    ),
    launcher("taskset", "", &[], 1, false),
    launcher("time", "fo", &["--format", "--output"], 0, false),
    launcher("timeout", "sk", &["--signal", "--kill-after"], 1, false),
    launcher("toybox", "", &[], 0, false),
    launcher("uname26", "", &[], 0, false),
    launcher("unbuffer", "", &[], 0, false),
    launcher(
        "unshare",
        "SGRw",
        &[
            "--setuid",
            "--setgid",
            "--root",
            "--wd",
            "--propagation",
            "--map-user",
            "--map-group",
            "--map-users",
            "--map-groups",
            "--setgroups",
            "--monotonic",
            "--boottime",
            "--load-interp",
        ],
        0,
        false,
    ),
    // Read by `watch_command`.
    launcher("watch", "nqs", &["--interval", "--equexit", "--shotsdir"], 0, false),
    launcher("wsl", "du", &["--distribution", "--user", "--cd", "--shell-type"], 0, false),
    launcher("x86_64", "", &[], 0, false),
    // `--eof[=END]`, `--max-lines[=N]` and `--replace[=R]` take a value only
    // after `=`.
    launcher(
        "xargs",
        "IEnPLsda",
        &["--max-args", "--max-procs", "--max-chars", "--delimiter", "--arg-file", "--process-slot-var"],
        0,
        false,
    ),
];

/// The rows of `LAUNCHERS` as 0.3.0 had them, for the launchers whose
/// options have been read differently since. Where this reading puts the
/// command elsewhere, it is kept too, so that nothing 0.3.0 read is missed.
const OLD_LAUNCHERS: &[Launcher] = &[
    launcher("env", "uC", &["--unset", "--chdir"], 0, true),
    launcher("watch", "nd", &["--interval"], 0, false),
    launcher(
        "xargs",
        "IEnPLsda",
        &["--max-args", "--max-procs", "--max-lines", "--max-chars", "--delimiter", "--arg-file", "--eof"],
        0,
        false,
    ),
];

/// Every long option of the programs that are read with more than the options
/// that take a value. getopt_long takes an option by any start that is
/// unique among them (`env --ch dir` is `env --chdir dir`). Sorted.
const GETOPT_LONG: &[(&str, &[&str])] = &[
    (
        "env",
        &[
            "--argv0",
            "--block-signal",
            "--chdir",
            "--debug",
            "--default-signal",
            "--env0-from",
            "--help",
            "--ignore-environment",
            "--ignore-signal",
            "--list-signal-handling",
            "--null",
            "--split-string",
            "--unset",
            "--version",
        ],
    ),
    (
        "sed",
        &[
            "--binary",
            "--debug",
            "--expression",
            "--file",
            "--follow-symlinks",
            "--help",
            "--in-place",
            "--line-length",
            "--null-data",
            "--posix",
            "--quiet",
            "--regexp-extended",
            "--sandbox",
            "--separate",
            "--silent",
            "--unbuffered",
            "--version",
            "--zero-terminated",
        ],
    ),
    (
        "sudo",
        &[
            "--askpass",
            "--auth-type",
            "--background",
            "--bell",
            "--chdir",
            "--chroot",
            "--close-from",
            "--command-timeout",
            "--edit",
            "--group",
            "--help",
            "--host",
            "--list",
            "--login",
            "--login-class",
            "--non-interactive",
            "--other-user",
            "--preserve-env",
            "--preserve-groups",
            "--prompt",
            "--remove-timestamp",
            "--reset-timestamp",
            "--role",
            "--set-home",
            "--shell",
            "--stdin",
            "--type",
            "--user",
            "--validate",
            "--version",
        ],
    ),
];

/// Options that take no value, or one only after `=`, and that an option
/// with a value starts with (`--strip`, `--strip-program`): getopt_long takes
/// an option in full before any longer one.
const COMPLETE_FLAGS: &[(&str, &str)] = &[
    ("install", "--strip"),
    ("parallel", "--compress"),
    ("parallel", "--group"),
    ("parallel", "--semaphore"),
    ("parallel", "--tag"),
    ("parallel", "--transfer"),
    ("strace", "--stack-trace"),
    ("strace", "--summary"),
];

/// `word` (`--ch`, `--ch=dir`) with the long option it names in full.
///
/// For a program of `GETOPT_LONG` that is the one option that starts so. For
/// any other it is the first of `valued`, its options that take a value,
/// that starts so and is not a flag in full (`COMPLETE_FLAGS`): where a flag
/// starts so too, getopt_long refuses the word and nothing runs.
///
/// Anything else is returned as it is: an option in full, one that no option
/// starts with, or a start several of `GETOPT_LONG` share. O(options).
fn full_long_option<'w>(program: &str, valued: &[&str], word: &'w str) -> Cow<'w, str> {
    let (name, value) = match word.split_once('=') {
        Some((name, _)) => (name, &word[name.len()..]),
        None => (word, ""),
    };
    if name.len() < 3 || !name.starts_with("--") {
        return Cow::Borrowed(word);
    }
    let table = GETOPT_LONG.iter().find(|(p, _)| *p == program).map(|(_, options)| *options);
    if table.unwrap_or(valued).contains(&name) || COMPLETE_FLAGS.contains(&(program, name)) {
        return Cow::Borrowed(word);
    }
    let mut starting = table.unwrap_or(valued).iter().filter(|o| o.starts_with(name));
    match (starting.next(), starting.next()) {
        (Some(_), Some(_)) if table.is_some() => Cow::Borrowed(word),
        (Some(full), _) => Cow::Owned(format!("{full}{value}")),
        (None, _) => Cow::Borrowed(word),
    }
}

/// Whether `word`, in full or by a start of it, is one of the long options
/// `options`.
fn starts_long_option(options: &[&str], word: &str) -> bool {
    word.len() > 2 && options.iter().any(|o| o.starts_with(word))
}

/// Launchers read since 0.4.0. A rule with `on_opaque: ask` or `deny`
/// still reads the words after them one by one, as it does after a
/// program the lexer does not follow, so that it misses nothing it found
/// before.
const NEW_LAUNCHERS: &[&str] = &[
    "arch",
    "i386",
    "ia64",
    "mips",
    "mips32",
    "mips64",
    "nocorrect",
    "noglob",
    "parisc",
    "parisc32",
    "parisc64",
    "ppc",
    "ppc32",
    "ppc64",
    "s390",
    "s390x",
    "sem",
    "setarch",
    "sg",
    "sparc",
    "sparc32",
    "sparc32bash",
    "sparc64",
    "uname26",
    "x86_64",
];

fn unwrap_command(program: &str, args: &[Word]) -> Unwrap {
    if SHELLS.contains(&program) {
        return shell_script(args);
    }
    if let Some(shell) = other_shell(program) {
        return other_shell_script(shell, args);
    }
    if program.eq_ignore_ascii_case("cmd") {
        return cmd_script(args);
    }
    if program.eq_ignore_ascii_case("powershell") || program.eq_ignore_ascii_case("pwsh") {
        return powershell_script(args, program.eq_ignore_ascii_case("powershell"));
    }
    if program.eq_ignore_ascii_case("invoke-expression") {
        return invoke_expression_script(args);
    }
    match program {
        "eval" => {
            if args.is_empty() {
                return Unwrap::None;
            }
            let script: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
            return Unwrap::Script { script: script.join(" "), pipefail: false };
        }
        "find" => {
            let mut ranges = Vec::new();
            let mut i = 0;
            while i < args.len() {
                if matches!(args[i].text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                    let start = i + 1;
                    let mut end = start;
                    while end < args.len() && !matches!(args[end].text.as_str(), ";" | "+") {
                        end += 1;
                    }
                    if end > start {
                        ranges.push(Range::new(start, end, Vec::new()));
                    }
                    i = end;
                }
                i += 1;
            }
            return if ranges.is_empty() { Unwrap::None } else { Unwrap::Wrapped(ranges) };
        }
        "trap" => return trap_script(args),
        "parallel" => return parallel_reading(args, &[]),
        "su" | "runuser" => {
            const VAL_LONG: &[&str] = &["--user", "--group", "--supp-group", "--shell", "--whitelist-environment"];
            // `runuser -u user [--] command ...` starts the command itself,
            // and what follows the command is the command's. `-u` counts
            // only among runuser's own options, before any `--`.
            let own = args.iter().position(|w| w.text == "--").map_or(args, |dashes| &args[..dashes]);
            let names_user = program == "runuser"
                && own.iter().any(|w| {
                    starts_long_option(&["--user"], w.text.split('=').next().unwrap_or("")) || is_short_cluster_with(&w.text, 'u')
                });
            if !names_user {
                // `su [options] [-] [user [argument ...]]`: the arguments
                // go to the user's shell, so `-c` counts wherever it stands.
                return match command_option(args, "ugGsw", VAL_LONG, &["--command", "--session-command"]) {
                    Some(script) => Unwrap::Script { script, pipefail: false },
                    None => Unwrap::None,
                };
            }
        }
        "script" => return script_command(args),
        // `alias n=npm` and then `n i` on a later line: bash (with
        // `expand_aliases`) and zsh run `npm i`, which is not followed.
        "alias" if args.iter().any(|w| w.text.contains('=')) => return Unwrap::Opaque(Opaque::Syntax),
        "watch" => return watch_command(args),
        "setarch" => return setarch_command(args),
        "arch" => return arch_command(args),
        "sg" => return sg_script(args),
        // GNU parallel's `--semaphore`. With no command it waits; it does
        // not read one from standard input.
        "sem" => {
            return match parallel_reading(args, &["--id", "--semaphorename", "--semaphoretimeout", "--st"]) {
                Unwrap::Stdin { .. } => Unwrap::None,
                other => other,
            }
        }
        _ => {}
    }
    let Some(l) = LAUNCHERS.iter().find(|l| l.name == program || (l.name == "wsl" && program.eq_ignore_ascii_case("wsl"))) else {
        return Unwrap::None;
    };
    let reading = launcher_reading(program, l, args, true);
    // Where an earlier reading of the words puts the command elsewhere, it
    // is kept as one that may not run: the one that does not take an
    // abbreviated long option for the option it starts (the first 0.4.0 build), and
    // the one with the table 0.3.0 had for this launcher.
    let plain = launcher_reading(program, l, args, false).ok();
    let old = OLD_LAUNCHERS.iter().find(|o| o.name == program).and_then(|o| launcher_reading(program, o, args, false).ok());
    let mut others: Vec<Range> = Vec::new();
    for o in plain.into_iter().chain(old) {
        if reading.as_ref().map_or(true, |r| r.start != o.start) && !others.iter().any(|k| k.start == o.start) {
            others.push(Range { maybe: true, ..o });
        }
    }
    match (reading, others.is_empty()) {
        (Ok(r), _) => Unwrap::Wrapped(std::iter::once(r).chain(others).collect()),
        (Err(Unwrap::None), false) => Unwrap::Wrapped(others),
        (Err(Unwrap::Script { script, .. }), false) => Unwrap::Mixed { script, ranges: others },
        (Err(other), _) => other,
    }
}

/// `NAME=value` as `env` reads it from its argv: a word that is not an
/// option and has a `=` after its first byte.
fn argv_assignment(text: &str) -> Option<(String, String)> {
    let (name, value) = text.split_once('=')?;
    (!name.is_empty() && !name.starts_with('-')).then(|| (name.to_owned(), value.to_owned()))
}

/// Where the command of launcher `l` starts among `args`, with the
/// assignments and the directory its options give it; or, as `Err`, what
/// the launcher does instead (`env -S '...'`, `command -v`, nothing).
/// With `abbrev`, a long option is read as the one it starts
/// (`full_long_option`).
fn launcher_reading(program: &str, l: &Launcher, args: &[Word], abbrev: bool) -> Result<Range, Unwrap> {
    // The option that starts the command in a directory.
    let chdir_short = match program {
        "env" => Some('C'),
        "sudo" | "run0" => Some('D'),
        _ => None,
    };
    let mut chdir: Option<Move> = None;
    let mut env = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        let t = w.text.as_str();
        if t == "--" {
            i += 1;
            break;
        }
        if l.assigns {
            // `env` takes an operand with a `=` in it for an assignment
            // however it was quoted (`env 'FOO=1' npm i`): it reads argv.
            if let Some(pair) = w.assignment().or_else(|| argv_assignment(t)) {
                env.push(pair);
                i += 1;
                continue;
            }
        }
        let full = if abbrev && t.starts_with("--") { full_long_option(program, l.val_long, t) } else { Cow::Borrowed(t) };
        if let Some(long) = full.strip_prefix("--") {
            let t = full.as_ref();
            if program == "env" && (t == "--split-string" || long.starts_with("split-string=")) {
                return Err(env_split_string(long.strip_prefix("split-string=").unwrap_or(""), &args[i + 1..]));
            }
            if matches!(program, "taskset" | "chrt" | "prlimit") && (t == "--pid" || t.starts_with("--pid=")) {
                // These act on a running process; nothing is started.
                return Err(Unwrap::None);
            }
            if chdir_short.is_some() {
                if let Some(dir) = long.strip_prefix("chdir=") {
                    chdir = Some(move_to(dir, w.dynamic));
                } else if t == "--chdir" {
                    chdir = args.get(i + 1).map(|d| move_to(&d.text, d.dynamic));
                }
            }
            i += if !t.contains('=') && l.val_long.contains(&t) { 2 } else { 1 };
            continue;
        }
        if program == "env" && t == "-" {
            // POSIX/GNU `env - <cmd>` is a synonym for `env -i <cmd>`.
            i += 1;
            continue;
        }
        if t.len() > 1 && t.starts_with('-') {
            let cluster = &t[1..];
            if program == "command" && cluster.contains(['v', 'V']) {
                // `command -v npm` looks a program up; it does not run it.
                return Err(Unwrap::None);
            }
            if matches!(program, "taskset" | "chrt" | "prlimit") && cluster.contains('p') {
                return Err(Unwrap::None);
            }
            if program == "env" {
                if let Some(p) = cluster.find('S') {
                    return Err(env_split_string(&cluster[p + 1..], &args[i + 1..]));
                }
            }
            // A value-taking option at the end of the cluster consumes the
            // next word; anywhere else the rest of the word is its value.
            let takes = cluster.char_indices().find(|(_, c)| l.val_short.contains(*c));
            let at_end = takes.is_some_and(|(p, c)| p + c.len_utf8() == cluster.len());
            if let Some((p, c)) = takes.filter(|(_, c)| Some(*c) == chdir_short) {
                chdir = if at_end {
                    args.get(i + 1).map(|d| move_to(&d.text, d.dynamic))
                } else {
                    Some(move_to(&cluster[p + c.len_utf8()..], w.dynamic))
                };
            }
            // `ltrace -d` is a flag in one ltrace and takes a depth in
            // another: a number after it is the depth.
            let depth = program == "ltrace" && cluster.ends_with('d') && args.get(i + 1).is_some_and(is_number);
            i += if at_end || depth { 2 } else { 1 };
            continue;
        }
        break;
    }
    if program == "chrt" {
        // `chrt [options] [priority] command`: the priority may be left
        // out for the policies that have none.
        if args.get(i).is_some_and(is_number) {
            i += 1;
        }
    } else {
        i = i.saturating_add(l.positional);
    }
    if program == "flock" && args.get(i).is_some_and(|w| matches!(w.text.as_str(), "-c" | "--command")) {
        // `flock file -c 'script'`: one string, run through the shell.
        return Err(match args.get(i + 1) {
            Some(w) => Unwrap::Script { script: w.text.clone(), pipefail: false },
            None => Unwrap::None,
        });
    }
    if program == "coproc" {
        // `coproc [NAME] { list; }`: the first command of the group follows
        // the brace. The rest of the list is lexed as usual.
        let brace = |at: usize| args.get(at).is_some_and(|w| w.text == "{");
        if brace(i) {
            i += 1;
        } else if brace(i + 1) {
            i += 2;
        }
    }
    if i < args.len() {
        Ok(Range { start: i, end: args.len(), env, chdir, maybe: false })
    } else {
        Err(Unwrap::None)
    }
}

/// procps `watch [options] command`: the words of the command are joined
/// and run with `sh -c`, or run as they are with `-x`. The reading of
/// 0.3.0, which took them as a command after other options, is kept as
/// one that may not run.
fn watch_command(args: &[Word]) -> Unwrap {
    let mut exec = false;
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        if t == "--" {
            i += 1;
            break;
        }
        if let Some(long) = t.strip_prefix("--") {
            // `--differences[=permanent]` takes a value only after `=`.
            // `--e` could be `--equexit`, `--errexit` or `--exec`.
            if long.len() > 1 && "exec".starts_with(long) {
                exec = true;
            } else if starts_long_option(&["--interval", "--equexit", "--shotsdir"], t) {
                i += 1;
            }
            i += 1;
            continue;
        }
        if t.len() > 1 && t.starts_with('-') {
            let mut step = 1;
            let cluster = &t[1..];
            for (p, c) in cluster.char_indices() {
                match c {
                    'x' => exec = true,
                    // `-d[permanent]`: the rest of the word is its value.
                    'd' => break,
                    'n' | 'q' | 's' => {
                        if p + 1 == cluster.len() {
                            step = 2;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += step;
            continue;
        }
        break;
    }
    let old = OLD_LAUNCHERS
        .iter()
        .find(|o| o.name == "watch")
        .and_then(|o| launcher_reading("watch", o, args, false).ok())
        .map(|o| Range { maybe: true, ..o });
    if exec {
        let mut ranges = Vec::new();
        if i < args.len() {
            ranges.push(Range::new(i, args.len(), Vec::new()));
        }
        ranges.extend(old.filter(|o| o.start != i));
        return if ranges.is_empty() { Unwrap::None } else { Unwrap::Wrapped(ranges) };
    }
    let words: Vec<&str> = args.get(i..).unwrap_or_default().iter().map(|w| w.text.as_str()).collect();
    match (words.is_empty(), old) {
        (false, Some(o)) => Unwrap::Mixed { script: words.join(" "), ranges: vec![o] },
        (false, None) => Unwrap::Script { script: words.join(" "), pipefail: false },
        (true, Some(o)) => Unwrap::Wrapped(vec![o]),
        (true, None) => Unwrap::None,
    }
}

/// util-linux `setarch [arch] [options] [command [argument ...]]`: the
/// first word is the architecture unless it is an option.
fn setarch_command(args: &[Word]) -> Unwrap {
    let mut i = usize::from(args.first().is_some_and(|w| !w.text.starts_with('-')));
    while let Some(w) = args.get(i) {
        let t = w.text.as_str();
        if t == "--" {
            i += 1;
            break;
        }
        if matches!(t, "--list" | "-h" | "--help" | "-V" | "--version") {
            return Unwrap::None;
        }
        if t.len() > 1 && t.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    if i < args.len() {
        Unwrap::Wrapped(vec![Range::new(i, args.len(), Vec::new())])
    } else {
        Unwrap::None
    }
}

/// macOS `arch [-x86_64 | -arm64 | -arch name ...] [-c] [-d name] [-e
/// name=value] command`.
fn arch_command(args: &[Word]) -> Unwrap {
    let mut i = 0;
    while let Some(w) = args.get(i) {
        let t = w.text.as_str();
        if t.len() < 2 || !t.starts_with('-') {
            break;
        }
        i += if matches!(t, "-arch" | "-d" | "-e") { 2 } else { 1 };
    }
    if i < args.len() {
        Unwrap::Wrapped(vec![Range::new(i, args.len(), Vec::new())])
    } else {
        Unwrap::None
    }
}

/// shadow `sg [-] [group [-c] command]`: the command is run with `sh -c`.
fn sg_script(args: &[Word]) -> Unwrap {
    let mut i = usize::from(args.first().is_some_and(|w| w.text == "-"));
    // The group.
    i += 1;
    if args.get(i).is_some_and(|w| w.text == "-c") {
        i += 1;
    }
    let words: Vec<&str> = args.get(i..).unwrap_or_default().iter().map(|w| w.text.as_str()).collect();
    if words.is_empty() {
        Unwrap::None
    } else {
        Unwrap::Script { script: words.join(" "), pipefail: false }
    }
}

/// `name[subscript]=value` (or `+=`): an array element assigned in front of
/// a command, which bash refuses (`not a valid identifier`) and then runs
/// the command.
fn is_element_assignment(w: &Word) -> bool {
    let t = w.text.as_bytes();
    let name = t.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
    if name == 0 || t[0].is_ascii_digit() || t.get(name) != Some(&b'[') {
        return false;
    }
    let Some(close) = find_byte(t, name + 1, b']') else { return false };
    match t.get(close + 1) {
        Some(b'=') => true,
        Some(b'+') => t.get(close + 2) == Some(&b'='),
        _ => false,
    }
}

/// The command after `a[0]=x` and the assignments that follow it.
fn element_assignment_command(rest: &[Word]) -> Unwrap {
    let mut env = Vec::new();
    let mut i = 0;
    while let Some(w) = rest.get(i) {
        if let Some(pair) = w.assignment() {
            env.push(pair);
        } else if !is_element_assignment(w) {
            break;
        }
        i += 1;
    }
    if i < rest.len() {
        Unwrap::Wrapped(vec![Range::new(i, rest.len(), env)])
    } else {
        Unwrap::None
    }
}

/// Whether `program` is one the lexer follows to the command it starts
/// (`env`, `sudo`, `timeout`, `strace`, ...). Shells, `eval`, `find`,
/// `trap`, `su`, `script` and `parallel` are read in ways of their own and
/// are not in this list.
pub fn is_launcher(program: &str) -> bool {
    LAUNCHERS.iter().any(|l| l.name == program)
}

/// Whether the lexer reads the command `program` starts: a launcher, a
/// shell, or one of the programs it follows in a way of its own. The
/// command inside is in `Lexed::commands` (or the line is marked opaque),
/// so the words after `program` need no second reading. The launchers of
/// `NEW_LAUNCHERS` are read and still get it, as they did before they
/// were read.
pub fn reads_through(program: &str) -> bool {
    (is_launcher(program) && !NEW_LAUNCHERS.contains(&program))
        || SHELLS.contains(&program)
        || other_shell(program).is_some()
        || matches!(program, "eval" | "find" | "parallel" | "runuser" | "script" | "su" | "trap")
        || ["cmd", "invoke-expression", "powershell", "pwsh", "wsl"].iter().any(|p| program.eq_ignore_ascii_case(p))
}

fn is_number(word: &Word) -> bool {
    !word.text.is_empty() && word.text.bytes().all(|b| b.is_ascii_digit())
}

/// `script`, which is two programs. util-linux: `script [options] [file]
/// [-- command ...]`, with `-c 'command'` among the options, which may
/// stand after the file. BSD: `script [options] [file [command ...]]`.
/// Where the two read a line differently, both readings are reported.
fn script_command(args: &[Word]) -> Unwrap {
    const VAL_SHORT: &str = "IOBTmEoF";
    const VAL_LONG: &[&str] =
        &["--log-in", "--log-out", "--log-io", "--log-timing", "--logging-format", "--echo", "--output-limit"];
    let dashes = args.iter().position(|w| w.text == "--");
    let own = dashes.map_or(args, |d| &args[..d]);
    let script = command_option(own, VAL_SHORT, VAL_LONG, &["--command"]);
    let mut ranges = Vec::new();
    match dashes {
        Some(d) if d + 1 < args.len() => ranges.push(Range::new(d + 1, args.len(), Vec::new())),
        Some(_) => {}
        None => {
            // BSD: the options, the file, then the command and all that
            // follows it.
            let mut i = 0;
            while i < args.len() {
                let t = args[i].text.as_str();
                if t.len() > 1 && t.starts_with('-') {
                    let separate = if t.starts_with("--") {
                        starts_long_option(VAL_LONG, t) || starts_long_option(&["--command"], t)
                    } else {
                        let cluster = &t[1..];
                        let takes = cluster.chars().position(|c| c == 'c' || VAL_SHORT.contains(c));
                        takes == Some(cluster.chars().count() - 1)
                    };
                    i += if separate { 2 } else { 1 };
                    continue;
                }
                break;
            }
            // A command does not start with a dash: `script out.log -c
            // 'cmd'` is the first program's.
            if args.get(i + 1).is_some_and(|w| !w.text.starts_with('-')) {
                ranges.push(Range::new(i + 1, args.len(), Vec::new()));
            }
        }
    }
    match (script, ranges.is_empty()) {
        (Some(script), true) => Unwrap::Script { script, pipefail: false },
        (Some(script), false) => Unwrap::Mixed { script, ranges },
        (None, false) => Unwrap::Wrapped(ranges),
        (None, true) => Unwrap::None,
    }
}

/// `-abc` with `flag` among its letters; never a long option.
fn is_short_cluster_with(word: &str, flag: char) -> bool {
    word.len() > 1 && word.starts_with('-') && !word.starts_with("--") && word[1..].contains(flag)
}

/// The script of a `-c <script>` option, wherever it stands among the
/// arguments (`su - user -c 'cmd'`, `script -qc 'cmd' /dev/null`).
/// `val_short` and `val_long` are the other options that take a value, so
/// that a value is not read as an option.
fn command_option(args: &[Word], val_short: &str, val_long: &[&str], command_long: &[&str]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        if let Some(long) = t.strip_prefix("--") {
            if let Some((name, value)) = long.split_once('=') {
                if starts_long_option(command_long, &t[..name.len() + 2]) {
                    return Some(value.to_owned());
                }
                i += 1;
                continue;
            }
            if starts_long_option(command_long, t) {
                return args.get(i + 1).map(|w| w.text.clone());
            }
            i += if starts_long_option(val_long, t) { 2 } else { 1 };
            continue;
        }
        if t.len() > 1 && t.starts_with('-') {
            let cluster = &t[1..];
            let mut step = 1;
            for (pos, ch) in cluster.char_indices() {
                let rest = &cluster[pos + ch.len_utf8()..];
                if ch == 'c' {
                    return if rest.is_empty() { args.get(i + 1).map(|w| w.text.clone()) } else { Some(rest.to_owned()) };
                }
                if val_short.contains(ch) {
                    if rest.is_empty() {
                        step = 2;
                    }
                    break;
                }
            }
            i += step;
            continue;
        }
        i += 1;
    }
    None
}

/// `trap 'script' SIGNAL ...`. A lone word is a signal to reset, and `-`
/// or an empty string resets or ignores.
fn trap_script(args: &[Word]) -> Unwrap {
    let mut i = 0;
    match args.first().map(|w| w.text.as_str()) {
        Some("--") => i = 1,
        // `trap -l`, `trap -p`: these print.
        Some(t) if t.len() > 1 && t.starts_with('-') => return Unwrap::None,
        _ => {}
    }
    if args.len() < i + 2 {
        return Unwrap::None;
    }
    let action = &args[i].text;
    if action.is_empty() || action == "-" {
        return Unwrap::None;
    }
    Unwrap::Script { script: action.clone(), pipefail: false }
}

/// GNU `parallel [options] command ... ::: arguments`: the command words are
/// joined and run through a shell. With no command, the lines of standard
/// input are the commands.
fn parallel_reading(args: &[Word], more_val_long: &[&str]) -> Unwrap {
    const VAL_SHORT: &str = "aCdEIJjLnNPsS";
    const VAL_LONG: &[&str] = &[
        "--arg-file",
        "--arg-file-sep",
        "--arg-sep",
        "--basefile",
        "--bf",
        "--block",
        "--block-size",
        "--block-timeout",
        "--colsep",
        "--compress-program",
        "--decompress-program",
        "--delay",
        "--delimiter",
        "--env",
        "--filter",
        "--group-by",
        "--halt",
        "--halt-on-error",
        "--joblog",
        "--jobs",
        "--load",
        "--max-args",
        "--max-chars",
        "--max-lines",
        "--max-procs",
        "--max-replace-args",
        "--memfree",
        "--memsuspend",
        "--nice",
        "--profile",
        "--recend",
        "--recstart",
        "--results",
        "--retries",
        "--return",
        "--rsync-opts",
        "--semaphore-name",
        "--semaphore-timeout",
        "--shard",
        "--ssh",
        "--ssh-delay",
        "--sshlogin",
        "--sshloginfile",
        "--tagstring",
        "--term-seq",
        "--timeout",
        "--tmpdir",
        "--total-jobs",
        "--transferfile",
        "--wd",
        "--workdir",
    ];
    let is_source = |t: &str| t.starts_with(":::");
    // Where the command starts. With `abbrev`, a long option is read by its
    // start too, as Getopt::Long takes it.
    let command = |abbrev: bool| {
        let mut i = 0;
        while let Some(t) = args.get(i).map(|w| w.text.as_str()) {
            if t == "--" {
                return Some(i + 1);
            }
            if is_source(t) {
                break;
            }
            if t.starts_with("--") {
                if matches!(t, "--help" | "--version" | "--citation") {
                    return None;
                }
                let takes = [VAL_LONG, more_val_long].iter().any(|valued| {
                    valued.contains(&t)
                        || (abbrev && !COMPLETE_FLAGS.contains(&("parallel", t)) && starts_long_option(valued, t))
                });
                i += if takes { 2 } else { 1 };
                continue;
            }
            if t.len() > 1 && t.starts_with('-') {
                let cluster = &t[1..];
                let takes = cluster.chars().position(|c| VAL_SHORT.contains(c));
                let last = cluster.chars().count().saturating_sub(1);
                i += if takes == Some(last) { 2 } else { 1 };
                continue;
            }
            break;
        }
        Some(i)
    };
    let Some(i) = command(true) else { return Unwrap::None };
    let end = args[i.min(args.len())..].iter().position(|w| is_source(&w.text)).map_or(args.len(), |p| i + p);
    if i >= end {
        // Arguments but no command (`parallel ::: 'npm i'`) run each
        // argument; a script on standard input is read like a shell's.
        let sources: Vec<&str> = args[end..].iter().map(|w| w.text.as_str()).filter(|t| !is_source(t)).collect();
        return if end < args.len() {
            if sources.is_empty() {
                Unwrap::None
            } else {
                Unwrap::Script { script: sources.join("\n"), pipefail: false }
            }
        } else {
            Unwrap::Stdin { pipefail: false }
        };
    }
    let script: Vec<&str> = args[i..end].iter().map(|w| w.text.as_str()).collect();
    let script = script.join(" ");
    if let Some(plain) = command(false).filter(|plain| *plain < i) {
        // The reading before 0.7.1 is kept, as `unwrap_command` keeps one.
        return Unwrap::Mixed { script, ranges: vec![Range { maybe: true, ..Range::new(plain, end, Vec::new()) }] };
    }
    Unwrap::Script { script, pipefail: false }
}

/// `cmd /c <script>` / `cmd /k <script>` (case-insensitive flags). From Git
/// Bash the switch is written `//c`, which keeps it from being turned into a
/// path.
fn cmd_script(args: &[Word]) -> Unwrap {
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        let switch = if t.starts_with("//") { &t[1..] } else { t };
        if switch.eq_ignore_ascii_case("/c") || switch.eq_ignore_ascii_case("/k") {
            let rest: Vec<&str> = args[i + 1..].iter().map(|w| w.text.as_str()).collect();
            return if rest.is_empty() {
                Unwrap::None
            } else {
                Unwrap::Script { script: rest.join(" "), pipefail: false }
            };
        }
        if t.starts_with('/') {
            i += 1;
            continue;
        }
        break;
    }
    Unwrap::None
}

/// The name of a PowerShell switch: after its `-` or `/`, and after a
/// second `-` (pwsh reads `--Command` as `-Command`). `None` for a word
/// that is not a switch.
fn ps_switch(flag: &str) -> Option<&str> {
    match flag.strip_prefix('-') {
        Some(rest) => Some(rest.strip_prefix('-').unwrap_or(rest)),
        None => flag.strip_prefix('/'),
    }
}

fn is_ps_command_flag(flag: &str) -> bool {
    let Some(rest) = ps_switch(flag) else {
        return false;
    };
    rest.eq_ignore_ascii_case("cmd") || starts_ps_switch(rest, "command", "c")
}

/// PowerShell takes a switch by any start of its name that is no shorter
/// than `least` (`-Exec` is `-ExecutionPolicy`).
fn starts_ps_switch(word: &str, name: &str, least: &str) -> bool {
    let word = word.to_ascii_lowercase();
    word.starts_with(least) && name.starts_with(&word)
}

/// The switches that take the next word as their value, each with its
/// shortest start (PowerShell's `CommandLineParameterParser`). `-e` starts
/// `-EncodedCommand` and `-i` starts `-Interactive`.
const PS_VALUE_SWITCHES: &[(&str, &str)] = &[
    ("executionpolicy", "ex"),
    ("windowstyle", "w"),
    ("workingdirectory", "wo"),
    ("inputformat", "inp"),
    ("outputformat", "o"),
    ("configurationname", "config"),
    ("configurationfile", "configurationf"),
    ("custompipename", "cus"),
    ("settingsfile", "settings"),
    ("version", "v"),
    ("psconsolefile", "psc"),
];

fn is_ps_value_flag(flag: &str) -> bool {
    let Some(rest) = ps_switch(flag) else {
        return false;
    };
    ["ep", "wd", "if", "of"].iter().any(|short| rest.eq_ignore_ascii_case(short))
        || PS_VALUE_SWITCHES.iter().any(|(name, least)| starts_ps_switch(rest, name, least))
}

/// `-EncodedCommand` (`-e`, `-ec`, `-enc`, ...) and `-EncodedArguments`
/// (`-ea`): a base64 script or arguments.
fn is_ps_encoded_flag(flag: &str) -> bool {
    let Some(rest) = ps_switch(flag) else {
        return false;
    };
    let lower = rest.to_ascii_lowercase();
    matches!(lower.as_str(), "e" | "ec" | "ea")
        || (lower.len() >= 2 && "encodedcommand".starts_with(&lower))
        || (lower.len() >= 8 && "encodedarguments".starts_with(&lower))
}

/// `powershell -Command <script>` / `pwsh -c <script>` (case-insensitive).
/// An encoded script (`-EncodedCommand`) is not decoded: the line is
/// opaque. Words after no switch are a command to Windows' `powershell`
/// (`windows`) and a script file to `pwsh`.
fn powershell_script(args: &[Word], windows: bool) -> Unwrap {
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        if t == "--" {
            break;
        }
        if windows && ps_switch(t).is_none() {
            let script: Vec<&str> = args[i..].iter().map(|w| w.text.as_str()).collect();
            return Unwrap::Script { script: script.join(" "), pipefail: false };
        }
        if is_ps_encoded_flag(t.split_once(':').map_or(t, |(flag, _)| flag)) {
            return Unwrap::Opaque(Opaque::Syntax);
        }
        if let Some((flag, attached)) = t.split_once(':') {
            if is_ps_command_flag(flag) {
                let mut parts: Vec<&str> = Vec::new();
                if !attached.is_empty() {
                    parts.push(attached);
                }
                parts.extend(args[i + 1..].iter().map(|w| w.text.as_str()));
                return if parts.is_empty() {
                    Unwrap::None
                } else {
                    Unwrap::Script { script: parts.join(" "), pipefail: false }
                };
            }
            i += 1;
            continue;
        }
        if is_ps_command_flag(t) {
            let rest: Vec<&str> = args[i + 1..].iter().map(|w| w.text.as_str()).collect();
            if rest.as_slice() == ["-"] {
                return Unwrap::Stdin { pipefail: false };
            }
            return if rest.is_empty() {
                Unwrap::None
            } else {
                Unwrap::Script { script: rest.join(" "), pipefail: false }
            };
        }
        if let Some(switch) = ps_switch(t) {
            if starts_ps_switch(switch, "file", "f") {
                return Unwrap::None;
            }
            i += if is_ps_value_flag(t) { 2 } else { 1 };
            continue;
        }
        break;
    }
    Unwrap::None
}

/// `Invoke-Expression <script>` / `Invoke-Expression -Command <script>`.
fn invoke_expression_script(args: &[Word]) -> Unwrap {
    let mut i = 0;
    if let Some(first) = args.first() {
        if let Some((flag, attached)) = first.text.split_once(':') {
            if is_ps_command_flag(flag) {
                let mut parts: Vec<&str> = Vec::new();
                if !attached.is_empty() {
                    parts.push(attached);
                }
                parts.extend(args[1..].iter().map(|w| w.text.as_str()));
                return if parts.is_empty() {
                    Unwrap::None
                } else {
                    Unwrap::Script { script: parts.join(" "), pipefail: false }
                };
            }
        } else if is_ps_command_flag(&first.text) {
            i = 1;
        }
    }
    let rest: Vec<&str> = args[i..].iter().map(|w| w.text.as_str()).collect();
    if rest.is_empty() {
        Unwrap::None
    } else {
        Unwrap::Script { script: rest.join(" "), pipefail: false }
    }
}

/// `env -S 'cmd args' more`: the string is split into a command line.
fn env_split_string(attached: &str, rest: &[Word]) -> Unwrap {
    let mut parts: Vec<&str> = Vec::new();
    if !attached.is_empty() {
        parts.push(attached);
    }
    parts.extend(rest.iter().map(|w| w.text.as_str()));
    if parts.is_empty() {
        Unwrap::None
    } else {
        Unwrap::Script { script: parts.join(" "), pipefail: false }
    }
}

/// What a shell invocation runs: `-c <script>`, a script file, or stdin.
/// With `-s` the operands are the script's arguments and the script is
/// read from standard input (`bash -s -- prod <<EOF`), and so it is when
/// the script file named is standard input (`bash /dev/stdin <<< '...'`).
fn shell_script(args: &[Word]) -> Unwrap {
    let mut has_c = false;
    let mut has_s = false;
    let mut pipefail = false;
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        // A lone `-` ends the options, as `--` does.
        if t == "--" || t == "-" {
            i += 1;
            break;
        }
        if t.starts_with("--") {
            i += if matches!(t, "--rcfile" | "--init-file") { 2 } else { 1 };
            continue;
        }
        if t.len() > 1 && (t.starts_with('-') || t.starts_with('+')) {
            let cluster = &t[1..];
            if t.starts_with('-') && cluster.contains('c') {
                has_c = true;
            }
            if t.starts_with('-') && cluster.contains('s') {
                has_s = true;
            }
            // `-o option` / `+o option` / `-O shopt` take the next word.
            if cluster.ends_with('o') {
                if let Some(opt) = args.get(i + 1) {
                    if opt.text == "pipefail" {
                        pipefail = t.starts_with('-');
                    }
                }
                i += 2;
            } else if cluster.ends_with('O') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        break;
    }
    match args.get(i) {
        Some(w) if has_c => Unwrap::Script { script: w.text.clone(), pipefail },
        // `-c` wins over `-s`; without it, `-s` reads standard input.
        _ if has_s && !has_c => Unwrap::Stdin { pipefail },
        Some(w) if matches!(w.text.as_str(), "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0") => {
            Unwrap::Stdin { pipefail }
        }
        Some(_) => Unwrap::None,
        None => Unwrap::Stdin { pipefail },
    }
}

/// The scripts a shell of `OTHER_SHELLS` is given in its options. Every
/// one of them runs (`fish -C 'a' -c 'b' -c 'c'`), so they are read as the
/// lines of one script. With no script and no file, the shell reads
/// standard input.
fn other_shell_script(shell: &OtherShell, args: &[Word]) -> Unwrap {
    // fish and xonsh take a long option by its start.
    let named = |list: &[&str], name: &str| {
        list.iter().map(|l| l.trim_start_matches('-')).any(|l| {
            l == name || (shell.style == OptionStyle::Getopt && !name.is_empty() && l.starts_with(name))
        })
    };
    let mut scripts: Vec<String> = Vec::new();
    // csh: `-c` was among the flags, and the script is the next argument.
    let mut next_is_script = false;
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        if t == "--" {
            i += 1;
            break;
        }
        let long = match shell.style {
            OptionStyle::Words if t.len() > 1 && t.starts_with('-') => Some(t.trim_start_matches('-')),
            OptionStyle::Words => None,
            _ => t.strip_prefix("--"),
        };
        if let Some(long) = long {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            let is_script = named(shell.script_long, name);
            match value {
                Some(value) => {
                    if is_script {
                        scripts.push(value.to_owned());
                    }
                    i += 1;
                }
                None if is_script => {
                    scripts.extend(args.get(i + 1).map(|w| w.text.clone()));
                    i += 2;
                }
                None => i += if named(shell.val_long, name) { 2 } else { 1 },
            }
            continue;
        }
        if t.len() > 1 && t.starts_with('-') {
            let cluster = &t[1..];
            let mut step = 1;
            if shell.style == OptionStyle::Letters {
                next_is_script |= cluster.contains(|c| shell.script_short.contains(c));
            } else {
                for (pos, ch) in cluster.char_indices() {
                    let rest = &cluster[pos + ch.len_utf8()..];
                    let is_script = shell.script_short.contains(ch);
                    if !is_script && !shell.val_short.contains(ch) {
                        continue;
                    }
                    if rest.is_empty() {
                        step = 2;
                        if is_script {
                            scripts.extend(args.get(i + 1).map(|w| w.text.clone()));
                        }
                    } else if is_script {
                        scripts.push(rest.to_owned());
                    }
                    break;
                }
            }
            i += step;
            continue;
        }
        break;
    }
    if next_is_script {
        scripts.extend(args.get(i).map(|w| w.text.clone()));
    }
    if scripts.is_empty() {
        return if i < args.len() { Unwrap::None } else { Unwrap::Stdin { pipefail: false } };
    }
    let mut script = scripts.join("\n");
    if shell.name == "nu" {
        // `^npm` runs the program `npm`, whatever else has that name.
        script = script.replace('^', "");
    }
    Unwrap::Script { script, pipefail: false }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_v040_lexing;
#[cfg(test)]
mod tests_v040_targets;
#[cfg(test)]
mod tests_r2_lexing;
#[cfg(test)]
mod tests_r2_targets;
#[cfg(test)]
mod tests_v071;
