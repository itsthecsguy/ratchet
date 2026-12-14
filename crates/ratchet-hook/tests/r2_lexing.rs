//! The hook on lines that once made the lexer lose its place or its time:
//! `$'...'` strings that end in an escaped backslash, and the lines whose
//! reading cost grew faster than their length.

use ratchet_hook::human_only_denial;

#[test]
fn a_command_after_an_ansi_c_string_with_a_control_backslash_is_seen_by_the_human_only_guard() {
    for line in ["echo $'\\c\\\\' ; ratchet off # '", "echo $'\\c\\' ' ; ratchet off # '", "echo $'\\c\\\\' && ratchet approve x # '"] {
        let denial = human_only_denial(line);
        assert!(denial.is_some_and(|d| d.command.starts_with("ratchet")), "{line}");
    }
    assert!(human_only_denial("echo $'\\c\\\\' ; echo off # '").is_none());
}
