//! How a line is read: the fixes of 0.4.0 to the lexer, here-documents,
//! loops and the shells and launchers it reads through.

use super::*;

fn programs(s: &str) -> Vec<String> {
    parse(s).into_iter().map(|c| c.program).collect()
}

#[test]
fn ansi_c_quoting_decodes_unicode_and_control_escapes() {
    assert_eq!(programs("$'\\u006epm' i"), ["npm"]);
    assert_eq!(programs("$'\\U0000006epm' i"), ["npm"]);
    assert_eq!(programs("$'\\u6e'pm i"), ["npm"]);
    assert_eq!(parse("echo $'\\u00e9'")[0].args, ["é"]);
    assert_eq!(parse("echo $'a\\bb\\fc\\vd'")[0].args, ["a\u{8}b\u{c}c\u{b}d"]);
    assert_eq!(parse("echo $'\\ca'")[0].args, ["\u{1}"]);
    // No digits, or no such character: as written.
    assert_eq!(parse("echo $'\\uzz'")[0].args, ["\\uzz"]);
    assert_eq!(parse("echo $'\\UD800x'")[0].args, ["\\UD800x"]);
}
