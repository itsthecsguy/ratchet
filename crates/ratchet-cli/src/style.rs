//! Zero-dependency TTY-aware ANSI styling and broken-pipe-safe stdout helpers.
//!
//! Respects global `--color auto|always|never`, `NO_COLOR`, `FORCE_COLOR`,
//! `CLICOLOR_FORCE`, `TERM=dumb`, and `std::io::stdout().is_terminal()`.
//! When styling is disabled (non-TTY pipes, tests, CI without `FORCE_COLOR`,
//! or `--color never`), every helper returns plain text unchanged.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::OnceLock;

use ratchet_core::types::Level;

/// Global `--color` CLI option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ColorChoice {
    /// Colorize only when stdout is a TTY (respecting `NO_COLOR` / `FORCE_COLOR` / `TERM=dumb`).
    #[default]
    Auto,
    /// Always emit ANSI color escape codes.
    Always,
    /// Never emit ANSI color escape codes.
    Never,
}

/// 0 = unset (evaluate Auto dynamically), 1 = enabled, 2 = disabled.
static COLOR_STATE: AtomicU8 = AtomicU8::new(0);

/// Pure resolution helper for color state, separated from process env for unit testing.
pub(crate) fn resolve_enabled(
    choice: ColorChoice,
    is_tty: bool,
    no_color: Option<&OsStr>,
    force_color: Option<&OsStr>,
    clicolor_force: Option<&OsStr>,
    term: Option<&OsStr>,
) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            if no_color.is_some_and(|v| !v.is_empty()) {
                return false;
            }
            let force_on = |v: Option<&OsStr>| {
                v.is_some_and(|s| !s.is_empty() && s != OsStr::new("0"))
            };
            if force_on(force_color) || force_on(clicolor_force) {
                return true;
            }
            if term.is_some_and(|t| t == OsStr::new("dumb")) {
                return false;
            }
            is_tty
        }
    }
}

fn compute_enabled(choice: ColorChoice) -> bool {
    resolve_enabled(
        choice,
        std::io::stdout().is_terminal(),
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var_os("FORCE_COLOR").as_deref(),
        std::env::var_os("CLICOLOR_FORCE").as_deref(),
        std::env::var_os("TERM").as_deref(),
    )
}

/// Configures global color mode from the parsed `--color` CLI option.
pub(crate) fn set_color_choice(choice: ColorChoice) {
    let state = if compute_enabled(choice) { 1 } else { 2 };
    COLOR_STATE.store(state, Ordering::Relaxed);
}

/// True when ANSI color escape sequences should be emitted on stdout.
pub fn enabled() -> bool {
    match COLOR_STATE.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => compute_enabled(ColorChoice::Auto),
    }
}

fn paint(code: &str, text: &str) -> String {
    if enabled() && !text.is_empty() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

pub fn ok(text: &str) -> String {
    paint("1;32", text)
}

pub fn warn(text: &str) -> String {
    paint("1;33", text)
}

pub fn err(text: &str) -> String {
    paint("1;31", text)
}

pub fn dim(text: &str) -> String {
    paint("2", text)
}

pub fn bold(text: &str) -> String {
    paint("1", text)
}

pub fn cyan(text: &str) -> String {
    paint("36", text)
}

pub fn green(text: &str) -> String {
    paint("32", text)
}

pub fn yellow(text: &str) -> String {
    paint("33", text)
}

pub fn red(text: &str) -> String {
    paint("31", text)
}

pub fn accent(text: &str) -> String {
    paint("1;36", text)
}

/// Styles `text` and right-pads with plain spaces to `width` characters, as
/// `{:width$}` counts them, so ANSI escape codes never disturb tabular
/// alignment.
pub fn styled_pad(text: &str, width: usize, f: fn(&str) -> String) -> String {
    let pad = width.saturating_sub(text.chars().count());
    let styled = f(text);
    if pad == 0 {
        styled
    } else {
        format!("{styled}{}", " ".repeat(pad))
    }
}

/// Semantic style function for a rule enforcement level.
pub fn level_fn(level: Level) -> fn(&str) -> String {
    match level {
        Level::Enforce => red,
        Level::Ask | Level::Warn => yellow,
        Level::Shadow => dim,
    }
}

/// Styles a rule level label padded to `width` visible columns.
pub fn level_padded(level: Level, width: usize) -> String {
    styled_pad(level.as_str(), width, level_fn(level))
}

// ---------------------------------------------------------------------------
// What reaches the terminal and the log
// ---------------------------------------------------------------------------

/// `text` with its control characters made visible (`\u001b`), so that a
/// file name, a quoted line or a rule message cannot move the cursor, clear
/// the screen or rewrite a line that was already printed.
///
/// A line feed, a tab and the carriage return of a CR LF pair are kept.
/// With `keep_color`, so is a colour sequence (`ESC [ digits m`): that is
/// what the helpers above write.
///
/// The visible form is the JSON escape of the character, four hex digits.
/// A `--json` document printed through here keeps its meaning: JSON has
/// already escaped U+0000 to U+001F, and the few controls it leaves raw
/// (U+007F, U+0080 to U+009F) stand only inside its strings, where the
/// escape reads back as the same character.
pub(crate) fn printable(text: &str, keep_color: bool) -> Cow<'_, str> {
    if !text.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        if !c.is_control() || c == '\n' || c == '\t' || (c == '\r' && after.starts_with('\n')) {
            out.push(c);
            rest = after;
            continue;
        }
        if keep_color && c == '\x1b' {
            if let Some(len) = color_sequence(after) {
                out.push(c);
                out.push_str(&after[..len]);
                rest = &after[len..];
                continue;
            }
        }
        // Every control character is below U+00A0: one UTF-16 unit.
        out.push_str(&format!("\\u{:04x}", u32::from(c)));
        rest = after;
    }
    Cow::Owned(out)
}

/// The length of `[ digits and semicolons m` at the start of `s`.
fn color_sequence(s: &str) -> Option<usize> {
    let body = s.strip_prefix('[')?;
    let digits = body.bytes().take_while(|b| b.is_ascii_digit() || *b == b';').count();
    (body.as_bytes().get(digits) == Some(&b'm')).then_some(digits + 2)
}

/// Whether GitHub Actions reads this process's output.
pub(crate) fn in_github_actions() -> bool {
    static IN_ACTIONS: OnceLock<bool> = OnceLock::new();
    *IN_ACTIONS.get_or_init(|| std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true"))
}

const COMMANDS_UNGUARDED: u8 = 0;
const COMMANDS_RUNNING: u8 = 1;
const COMMANDS_STOPPED: u8 = 2;

/// Whether the report is kept apart from workflow commands, and whether the
/// runner is at present told to read none.
static COMMANDS: AtomicU8 = AtomicU8::new(COMMANDS_UNGUARDED);
/// Whether the last byte written to stdout ended a line.
static LINE_START: AtomicBool = AtomicBool::new(true);
static STOP_TOKEN: OnceLock<String> = OnceLock::new();

/// The word that turns workflow commands back on. The runner takes any
/// word, and whoever knows it can end the pause, so it is drawn at random
/// for each run: the text of the repository is written before it exists.
fn stop_token() -> &'static str {
    STOP_TOKEN.get_or_init(|| {
        use std::hash::{BuildHasher, Hasher};
        let word = || std::collections::hash_map::RandomState::new().build_hasher().finish();
        format!("ratchet-{:016x}{:016x}", word(), word())
    })
}

/// From here on, what is printed to stdout is a report for a person, and a
/// GitHub Actions runner must not act on it.
///
/// The runner reads every line of a step's output for workflow commands
/// (`::error ...::`, and `##[...]` anywhere in a line). A report quotes
/// file names and lines of the repository, and in a pull request from a
/// fork those are written by a stranger. So the report is printed between
/// `::stop-commands::<token>` and `::<token>::`, and only the annotations
/// Ratchet writes itself, through `annotation`, are printed outside.
pub(crate) fn guard_workflow_commands() {
    let _ = COMMANDS.compare_exchange(COMMANDS_UNGUARDED, COMMANDS_RUNNING, Ordering::Relaxed, Ordering::Relaxed);
}

/// `guard_workflow_commands`, where GitHub Actions reads the output.
pub(crate) fn guard_report_in_actions() {
    if in_github_actions() {
        guard_workflow_commands();
    }
}

/// `text` with nothing in it that a GitHub Actions runner reads as a
/// workflow command: `##[` anywhere in a line, and `::` at the start of
/// one, each get a space between their first two characters.
///
/// This is for stderr, which the runner reads as it reads stdout, and for
/// what a command other than a report prints to stdout. A pause of workflow
/// commands cannot cover stderr: the two streams reach the runner in no
/// fixed order, so the line that ends a pause on one could end it for the
/// other too soon.
pub(crate) fn inert(text: &str) -> Cow<'_, str> {
    let starts_command = |line: &str| line.trim_start().starts_with("::");
    if !text.contains("##[") && !text.split('\n').any(starts_command) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for (n, line) in text.split('\n').enumerate() {
        if n > 0 {
            out.push('\n');
        }
        let line = line.replace("##[", "# #[");
        if starts_command(&line) {
            let indent = line.len() - line.trim_start().len();
            out.push_str(&line[..indent]);
            out.push_str(": :");
            out.push_str(&line[indent + 2..]);
        } else {
            out.push_str(&line);
        }
    }
    Cow::Owned(out)
}

/// A JSON document as it is printed: the same document to a parser, with
/// nothing in it that a terminal or a GitHub Actions runner acts on.
///
/// JSON leaves U+007F and U+0080 to U+009F raw, and the runner reads `##[`
/// anywhere in a line as a workflow command. In a JSON document both stand
/// only inside a string, where an escape reads back as the same character:
/// the second `#` is written `\u0023`. A line of a document starts with a
/// bracket, a quote or a value, never with `::`, so that form needs nothing.
pub(crate) fn document(text: &str) -> Cow<'_, str> {
    let text = printable(text, false);
    if text.contains("##[") {
        Cow::Owned(text.replace("##[", "#\\u0023["))
    } else {
        text
    }
}

/// Whether a part of the output is lost: a full disk, not a closed pipe.
static WRITE_FAILED: AtomicBool = AtomicBool::new(false);

/// Says once that the output is not whole. The command goes on, since what
/// it writes to the repository does not depend on it.
fn write_failed(e: &std::io::Error) {
    if !WRITE_FAILED.swap(true, Ordering::Relaxed) {
        err_str(&format!("ratchet: cannot write the output: {e}\n"));
    }
}

fn write_stdout(stdout: &mut std::io::StdoutLock<'_>, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Err(e) = stdout.write_all(text.as_bytes()) {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        write_failed(&e);
    }
    LINE_START.store(text.ends_with('\n'), Ordering::Relaxed);
}

/// Turns workflow commands back on, if the guard turned them off.
fn resume_commands(stdout: &mut std::io::StdoutLock<'_>) {
    if COMMANDS.compare_exchange(COMMANDS_STOPPED, COMMANDS_RUNNING, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        if !LINE_START.load(Ordering::Relaxed) {
            write_stdout(stdout, "\n");
        }
        write_stdout(stdout, &format!("::{}::\n", stop_token()));
    }
}

/// Writes to stdout; a closed pipe (`ratchet status | head -1`) ends the
/// process quietly with exit 0 instead of the panic `println!` raises.
pub(crate) fn out_str(text: &str) {
    if text.is_empty() {
        return;
    }
    let text = printable(text, enabled());
    let mut stdout = std::io::stdout().lock();
    if COMMANDS.compare_exchange(COMMANDS_RUNNING, COMMANDS_STOPPED, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        write_stdout(&mut stdout, &format!("::stop-commands::{}\n", stop_token()));
    }
    // Outside a guarded report (`ratchet status`, `doctor`, ...) the runner
    // still reads every line, so the text itself is made inert.
    if COMMANDS.load(Ordering::Relaxed) == COMMANDS_UNGUARDED && in_github_actions() {
        write_stdout(&mut stdout, &inert(&text));
    } else {
        write_stdout(&mut stdout, &text);
    }
}

/// Writes a JSON document (`--json`, SARIF) to stdout: outside the guarded
/// report, since it is read by a program, and through `document`.
pub(crate) fn out_document(text: &str) {
    let text = document(text);
    let mut stdout = std::io::stdout().lock();
    resume_commands(&mut stdout);
    write_stdout(&mut stdout, &text);
}

/// Writes a shell script of Ratchet's own as it is: it quotes nothing of
/// the repository, and a changed byte would break it.
pub(crate) fn out_script(bytes: &[u8]) {
    let mut stdout = std::io::stdout().lock();
    resume_commands(&mut stdout);
    if let Ok(text) = std::str::from_utf8(bytes) {
        write_stdout(&mut stdout, text);
    }
}

/// `value` as an indented JSON document on stdout, with a final line feed.
pub(crate) fn out_json<T: serde::Serialize + ?Sized>(value: &T) -> serde_json::Result<()> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    out_document(&text);
    Ok(())
}

/// Writes one workflow command of Ratchet's own (`::error file=...::...`),
/// outside the guarded report.
pub(crate) fn annotation(command: &str) {
    let command = printable(command, false);
    let mut stdout = std::io::stdout().lock();
    resume_commands(&mut stdout);
    write_stdout(&mut stdout, &command);
    write_stdout(&mut stdout, "\n");
}

/// Ends the guarded report. Called before the process exits, so that the
/// steps and commands after Ratchet are read as usual. False when a part of
/// the output could not be written: a cut report or JSON document must not
/// pass for a whole one.
pub(crate) fn finish() -> bool {
    let mut stdout = std::io::stdout().lock();
    resume_commands(&mut stdout);
    if let Err(e) = stdout.flush() {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            write_failed(&e);
        }
    }
    !WRITE_FAILED.load(Ordering::Relaxed)
}

/// Writes to stderr, with control characters made visible and, in GitHub
/// Actions, with nothing the runner reads as a workflow command.
pub(crate) fn err_str(text: &str) {
    let text = printable(text, false);
    let text = if in_github_actions() { inert(&text) } else { Cow::Borrowed(text.as_ref()) };
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

/// `println!` through `out_str`.
macro_rules! outln {
    () => {
        $crate::style::out_str("\n")
    };
    ($($arg:tt)*) => {
        $crate::style::out_str(&format!("{}\n", format_args!($($arg)*)))
    };
}
pub(crate) use outln;

/// `print!` through `out_str`.
macro_rules! out {
    ($($arg:tt)*) => {
        $crate::style::out_str(&format!($($arg)*))
    };
}
pub(crate) use out;

/// `eprintln!` through `err_str`.
macro_rules! errln {
    ($($arg:tt)*) => {
        $crate::style::err_str(&format!("{}\n", format_args!($($arg)*)))
    };
}
pub(crate) use errln;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_resolution_respects_flags_and_env() {
        let one = Some(OsStr::new("1"));
        let zero = Some(OsStr::new("0"));
        let empty = Some(OsStr::new(""));
        let dumb = Some(OsStr::new("dumb"));
        let xterm = Some(OsStr::new("xterm-256color"));

        // Explicit flags always win.
        assert!(resolve_enabled(ColorChoice::Always, false, one, None, None, dumb));
        assert!(!resolve_enabled(ColorChoice::Never, true, None, one, one, xterm));

        // Auto on TTY vs non-TTY.
        assert!(resolve_enabled(ColorChoice::Auto, true, None, None, None, xterm));
        assert!(!resolve_enabled(ColorChoice::Auto, false, None, None, None, xterm));

        // NO_COLOR disables on TTY (empty NO_COLOR does not per no-color.org).
        assert!(!resolve_enabled(ColorChoice::Auto, true, one, None, None, xterm));
        assert!(!resolve_enabled(ColorChoice::Auto, true, one, one, None, xterm));
        assert!(resolve_enabled(ColorChoice::Auto, true, empty, None, None, xterm));

        // FORCE_COLOR / CLICOLOR_FORCE enable on non-TTY unless "0" or empty.
        assert!(resolve_enabled(ColorChoice::Auto, false, None, one, None, xterm));
        assert!(resolve_enabled(ColorChoice::Auto, false, None, None, one, xterm));
        assert!(!resolve_enabled(ColorChoice::Auto, false, None, zero, None, xterm));
        assert!(!resolve_enabled(ColorChoice::Auto, false, None, empty, zero, xterm));

        // TERM=dumb disables on TTY when not forced.
        assert!(!resolve_enabled(ColorChoice::Auto, true, None, None, None, dumb));
        assert!(resolve_enabled(ColorChoice::Auto, true, None, one, None, dumb));
    }

    #[test]
    fn control_characters_are_made_visible_and_plain_text_is_not_copied() {
        assert!(matches!(printable("plain text\n\twith a tab\n", false), Cow::Borrowed(_)));
        assert!(matches!(printable("naïve ✓ 日本語\n", false), Cow::Borrowed(_)));
        assert_eq!(printable("a\x1b[2Jb", false), "a\\u001b[2Jb");
        assert_eq!(printable("a\x1b]0;title\x07b", true), "a\\u001b]0;title\\u0007b");
        assert_eq!(printable("line\rover", false), "line\\u000dover");
        assert_eq!(printable("dos\r\nline\r\n", false), "dos\r\nline\r\n");
        assert_eq!(printable("del\x7f nul\0 c1\u{9b}", false), "del\\u007f nul\\u0000 c1\\u009b");
        // A colour sequence is kept only where colour is on; nothing else
        // that starts with ESC is.
        assert_eq!(printable("\x1b[1;31mred\x1b[0m", true), "\x1b[1;31mred\x1b[0m");
        assert_eq!(printable("\x1b[1;31mred\x1b[0m", false), "\\u001b[1;31mred\\u001b[0m");
        assert_eq!(printable("\x1b[2J \x1b[1;1H \x1b[", true), "\\u001b[2J \\u001b[1;1H \\u001b[");
        // What JSON leaves raw inside a string reads back as itself.
        let doc = serde_json::json!({ "path": "a\u{7f}b\u{85}c\u{1b}d" }).to_string();
        assert!(doc.contains('\u{7f}') && doc.contains('\u{85}'), "{doc}");
        let printed = printable(&doc, false);
        assert!(!printed.chars().any(char::is_control), "{printed}");
        let back: serde_json::Value = serde_json::from_str(&printed).unwrap();
        assert_eq!(back["path"], "a\u{7f}b\u{85}c\u{1b}d");
    }

    #[test]
    fn a_line_for_stderr_holds_no_workflow_command() {
        assert!(matches!(inert("ratchet lint: a.md is not linted: no such file\n"), Cow::Borrowed(_)));
        assert!(matches!(inert("use std::fmt; see a::b\n"), Cow::Borrowed(_)));
        assert_eq!(inert("ratchet: x ##[error]forged\n"), "ratchet: x # #[error]forged\n");
        assert_eq!(inert("ratchet: a\n::error file=a::forged\n  ::add-mask::x\n"), "ratchet: a\n: :error file=a::forged\n  : :add-mask::x\n");
        // Breaking one form does not make the other.
        assert_eq!(inert("##[::x"), "# #[::x");
        assert_eq!(inert("::##[x]"), ": :# #[x]");
    }

    #[test]
    fn a_document_reads_back_the_same_and_holds_no_workflow_command() {
        let value = serde_json::json!({
            "##[error]key": "a ###[warning]b \u{7f} \u{9b} \\##[x]",
            "list": [1, "##[", "plain # #[ text"],
        });
        let text = serde_json::to_string_pretty(&value).unwrap();
        let shown = document(&text);
        assert!(!shown.contains("##[") && !shown.contains('\u{7f}') && !shown.contains('\u{9b}'), "{shown}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&shown).unwrap(), value);
        assert!(!shown.lines().any(|line| line.trim_start().starts_with("::")));
        // A document with nothing to escape is not copied.
        assert!(matches!(document("{\n  \"a\": 1\n}\n"), Cow::Borrowed(_)));
    }

    #[test]
    fn the_stop_token_is_one_long_word() {
        let token = stop_token();
        assert_eq!(token, stop_token());
        assert!(token.len() > 32 && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'), "{token}");
    }

    #[test]
    fn styled_pad_preserves_plain_width_when_disabled() {
        // Under cargo test (non-TTY, default Auto), color is disabled unless forced.
        if !enabled() {
            assert_eq!(ok("ok "), "ok ");
            assert_eq!(warn("wn "), "wn ");
            assert_eq!(err("!! "), "!! ");
            assert_eq!(styled_pad("ok", 5, ok), "ok   ");
            assert_eq!(styled_pad("éé", 5, ok), "éé   ");
            assert_eq!(level_padded(Level::Enforce, 7), "enforce");
            assert_eq!(level_padded(Level::Warn, 7), "warn   ");
            assert_eq!(level_padded(Level::Ask, 7), "ask    ");
            assert_eq!(level_padded(Level::Shadow, 7), "shadow ");
        }
    }
}
