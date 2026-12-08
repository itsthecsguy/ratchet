//! Zero-dependency TTY-aware ANSI styling and broken-pipe-safe stdout helpers.
//!
//! Respects global `--color auto|always|never`, `NO_COLOR`, `FORCE_COLOR`,
//! `CLICOLOR_FORCE`, `TERM=dumb`, and `std::io::stdout().is_terminal()`.
//! When styling is disabled (non-TTY pipes, tests, CI without `FORCE_COLOR`,
//! or `--color never`), every helper returns plain text unchanged.

use std::ffi::OsStr;
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicU8, Ordering};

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

/// Styles `text` and right-pads with plain spaces to `width` visible columns
/// so ANSI escape codes never disturb tabular alignment.
pub fn styled_pad(text: &str, width: usize, f: fn(&str) -> String) -> String {
    let pad = width.saturating_sub(text.len());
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

/// Writes to stdout; a closed pipe (`ratchet status | head -1`) ends the
/// process quietly with exit 0 instead of the panic `println!` raises.
pub(crate) fn out_str(text: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout.write_all(text.as_bytes()) {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
    }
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
    fn styled_pad_preserves_plain_width_when_disabled() {
        // Under cargo test (non-TTY, default Auto), color is disabled unless forced.
        if !enabled() {
            assert_eq!(ok("ok "), "ok ");
            assert_eq!(warn("wn "), "wn ");
            assert_eq!(err("!! "), "!! ");
            assert_eq!(styled_pad("ok", 5, ok), "ok   ");
            assert_eq!(level_padded(Level::Enforce, 7), "enforce");
            assert_eq!(level_padded(Level::Warn, 7), "warn   ");
            assert_eq!(level_padded(Level::Ask, 7), "ask    ");
            assert_eq!(level_padded(Level::Shadow, 7), "shadow ");
        }
    }
}
