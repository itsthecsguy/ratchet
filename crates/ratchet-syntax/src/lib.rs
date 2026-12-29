//! ratchet-syntax: parsers of untrusted bytes. Pure: no IO; file
//! contents are passed in by the caller.
#![forbid(unsafe_code)]

pub mod checks;
pub mod guidance;
pub mod ja;
pub mod skill;
pub mod tr;
pub mod weaken;

pub use checks::{Diagnostic, Severity};
