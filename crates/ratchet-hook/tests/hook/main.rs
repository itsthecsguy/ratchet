//! The integration tests of the hook handlers: one binary, a module per file.
//! The environment they run in is set once, in `support::process_root`.
//!
//! Some tests start the `hook_entry` example, which `cargo test -p
//! ratchet-hook` builds and `--test hook` alone does not.
#![forbid(unsafe_code)]

mod support;

mod hooks;
mod r2_lexing;
mod r2_shell_targets;
mod v040_shell_targets;
