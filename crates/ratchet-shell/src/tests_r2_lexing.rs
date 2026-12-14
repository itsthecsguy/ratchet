//! How a line is read, second round of 0.4.0 fixes: where `$'...'` ends
//! and what it holds, the cost of reading adversarial lines (loop
//! substitutions, `((`, trims, deep groups), pipelines continued on the
//! next line, and the commands a line keeps when it lists many.

use super::*;

fn programs(s: &str) -> Vec<String> {
    parse(s).into_iter().map(|c| c.program).collect()
}

fn targets_of(s: &str, at: usize) -> Vec<String> {
    parse(s).get(at).map(|c| c.write_targets.clone()).unwrap_or_default()
}

/// What bash 5.3 (`LC_ALL=en_US.UTF-8`) makes of `$'<text>'`, found with
/// `printf '[%s]' $'<text>' next | od -An -tx1` while writing this table.
const ANSI_C: &[(&str, &[u8])] = &[
    // Plain escapes.
    ("\\n", b"\n"),
    ("\\t", b"\t"),
    ("\\r", b"\r"),
    ("\\a", b"\x07"),
    ("\\b", b"\x08"),
    ("\\f", b"\x0c"),
    ("\\v", b"\x0b"),
    ("\\e", b"\x1b"),
    ("\\E", b"\x1b"),
    ("\\\\", b"\\"),
    ("\\'", b"'"),
    ("\\\"", b"\""),
    ("\\?", b"?"),
    ("a\\'b", b"a'b"),
    // Anything else keeps its backslash.
    ("\\z", b"\\z"),
    ("\\q", b"\\q"),
    ("\\ ", b"\\ "),
    ("\\$", b"\\$"),
    ("\\`", b"\\`"),
    ("\\N", b"\\N"),
    ("\\\n", b"\\\n"),
    ("\\8", b"\\8"),
    ("\\u{41}z", b"\\u{41}z"),
    // `\cX`.
    ("\\ca", b"\x01"),
    ("\\cA", b"\x01"),
    ("\\cAz", b"\x01z"),
    ("\\cz", b"\x1a"),
    ("\\c[", b"\x1b"),
    ("\\c]", b"\x1d"),
    ("\\c^", b"\x1e"),
    ("\\c_", b"\x1f"),
    ("\\c?", b"\x7f"),
    ("\\c1", b"\x11"),
    ("\\c-", b"\x0d"),
    ("\\c\\\\", b"\x1c"),
    ("\\c\\\\x", b"\x1cx"),
    ("\\c\\\\\\\\", b"\x1c\\"),
    ("\\c\\\\\\\\x", b"\x1c\\x"),
    ("\\c\\x41", b"\x1cx41"),
    ("\\c\\n", b"\x1cn"),
    ("\\c\\'", b"\x1c'"),
    ("\\c\\' ", b"\x1c' "),
    ("\\c", b"\\c"),
    ("\\c\u{e9}", b"\x03\xa9"),
    // A control character that is NUL ends the value.
    ("\\c@", b""),
    ("\\c@x", b""),
    ("\\c ", b""),
    ("\\c`z", b""),
    // Hex.
    ("\\x41", b"A"),
    ("\\x4", b"\x04"),
    ("a\\x4g", b"a\x04g"),
    ("\\x414", b"A4"),
    ("\\xFF", b"\xff"),
    ("\\x", b"\\x"),
    ("\\xg", b"\\xg"),
    ("\\x{41}", b"A"),
    ("\\x{4142}z", b"Bz"),
    ("\\x{0041}z", b"Az"),
    ("\\x{000000041}z", b"Az"),
    ("\\x{41", b"A"),
    ("\\x{4", b"\x04"),
    ("\\x{41z}", b"Az}"),
    ("\\x{e9}z", b"\xe9z"),
    ("\\x{FF}z", b"\xffz"),
    ("\\x{}", b""),
    ("\\x{}z", b""),
    ("\\x{", b""),
    ("\\x{zz}", b""),
    ("\\x{100}z", b""),
    ("\\x{110000}z", b""),
    ("\\x00x", b""),
    // Octal.
    ("\\1", b"\x01"),
    ("\\01", b"\x01"),
    ("\\12", b"\n"),
    ("\\012", b"\n"),
    ("\\0123", b"\n3"),
    ("\\123", b"S"),
    ("\\1234", b"S4"),
    ("\\777", b"\xff"),
    ("\\0", b""),
    ("\\0x", b""),
    ("\\08", b""),
    ("a\\08b", b"a"),
    ("a\\0b", b"a"),
    ("\\400", b""),
    // Code points.
    ("\\u41", b"A"),
    ("\\u0041", b"A"),
    ("\\u00410", b"A0"),
    ("\\U41", b"A"),
    ("\\U00000041x", b"Ax"),
    ("\\u00e9", "\u{e9}".as_bytes()),
    ("\\U0001F600", "\u{1F600}".as_bytes()),
    ("a\\u0080b", b"a\xc2\x80b"),
    ("a\\u07FFb", b"a\xdf\xbfb"),
    ("a\\u0800b", b"a\xe0\xa0\x80b"),
    ("a\\uFFFFb", b"a\xef\xbf\xbfb"),
    ("\\uD800", b"\xed\xa0\x80"),
    ("\\UD800x", b"\xed\xa0\x80x"),
    ("a\\U0010FFFFb", b"a\xf4\x8f\xbf\xbfb"),
    ("\\U110000", b"\xf4\x90\x80\x80"),
    ("a\\U001FFFFFb", b"a\xf7\xbf\xbf\xbfb"),
    ("a\\U00200000b", b"a\xf8\x88\x80\x80\x80b"),
    ("a\\U03FFFFFFb", b"a\xfb\xbf\xbf\xbf\xbfb"),
    ("a\\U04000000b", b"a\xfc\x84\x80\x80\x80\x80b"),
    ("a\\U123456789b", b"a\xfc\x92\x8d\x85\x99\xb89b"),
    ("\\U7FFFFFFFx", b"\xfd\xbf\xbf\xbf\xbf\xbfx"),
    ("\\U80000000x", b"x"),
    ("\\UFFFFFFFFx", b"x"),
    ("\\UFFFFFFFF", b""),
    ("\\u", b"\\u"),
    ("\\uz", b"\\uz"),
    ("\\u0000x", b""),
];

#[test]
fn ansi_c_escapes_decode_to_the_bytes_bash_makes() {
    for (text, bash) in ANSI_C {
        assert_eq!(ansi_c_decode(text.as_bytes()), *bash, "$'{text}'");
    }
}

#[test]
fn ansi_c_strings_end_where_bash_ends_them() {
    // Each string of the table, between two words: the words around it
    // are where bash has them, and it holds what bash makes of it.
    for (text, bash) in ANSI_C {
        let line = format!("printf '[%s]' $'{text}' next");
        let lexed = lex(&line);
        let args: Vec<&str> = lexed.commands.iter().flat_map(|c| c.args.iter().map(String::as_str)).collect();
        let want = String::from_utf8_lossy(bash);
        assert_eq!(args, ["[%s]", &want, "next"], "{line}");
        assert!(lexed.opaque.is_empty(), "{line}: {:?}", lexed.opaque);
    }
    // `\c\\` is one byte, and the `;` after the string separates commands.
    assert_eq!(programs("echo $'\\c\\\\' ; npm i # '"), ["echo", "npm"]);
    // `\c\'` takes one backslash, and the quote after it is a character.
    assert_eq!(programs("echo $'\\c\\' ' ; npm i # '"), ["echo", "npm"]);
    assert_eq!(parse("echo $'\\c\\' ' ; npm i # '")[0].args, ["\u{1c}' "]);
    for (line, last) in [
        ("echo $'\\c\\\\' ; echo x > .env ; cat .env # '", "cat"),
        ("echo $'\\c\\\\' ; git push --force origin main # '", "git"),
        ("echo $'\\c\\\\' ; ratchet off # '", "ratchet"),
    ] {
        assert_eq!(programs(line).last().map(String::as_str), Some(last), "{line}");
    }
    assert_eq!(targets_of("echo $'\\c\\\\' ; echo x > .env # '", 1), [".env"]);
    assert_eq!(parse("echo $'\\c\\\\'\\''x'")[0].args, ["\u{1c}'x"]);
    assert_eq!(parse("echo $'a\\\\'b'c'")[0].args, ["a\\bc"]);
    // A NUL ends the value; the word goes on after the quote.
    assert_eq!(programs("$'np\\0zz'm i"), ["npm"]);
    assert_eq!(programs("$'np\\x00'm i"), ["npm"]);
    assert_eq!(programs("$'np\\c@'m i"), ["npm"]);
    assert_eq!(programs("$'np\\u0000'm i"), ["npm"]);
    // Inside double quotes it is not ANSI-C quoting.
    assert_eq!(parse("echo \"$'x'\"")[0].args, ["$'x'"]);
    // Unterminated: to the end of the line.
    let lexed = lex("echo $'\\c\\\\ ; npm i");
    assert!(lexed.opaque.contains(&Opaque::Unterminated));
    assert_eq!(programs("echo $'abc\\"), ["echo"]);
}
