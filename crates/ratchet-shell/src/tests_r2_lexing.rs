//! How a line is read, second round of 0.4.0 fixes: where `$'...'` ends
//! and what it holds, the cost of reading adversarial lines (loop
//! substitutions, `((`, trims, deep groups), pipelines continued on the
//! next line, and the commands a line keeps when it lists many.

use super::*;

fn programs(s: &str) -> Vec<String> {
    parse(s).into_iter().map(|c| c.program).collect()
}

fn has(s: &str, program: &str) -> bool {
    programs(s).iter().any(|p| p == program)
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

/// Lexes `line`, failing when that takes longer than a generous bound for
/// a debug build (the cost these tests pin was seconds, or more).
fn lex_in_time(line: &str) -> Lexed {
    let started = std::time::Instant::now();
    let lexed = lex(line);
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(2), "{} bytes took {took:?}", line.len());
    lexed
}

/// A small deterministic generator for the equivalence tests.
fn next_random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn the_arithmetic_test_finds_what_a_scan_from_each_parenthesis_finds() {
    // Each alphabet is weighted towards `(`; `#` and `$'` are read by the
    // tokenizer and not by the scan, the way a line can make them differ.
    let alphabets: [&[u8]; 3] = [b"(((()))$${}\"'`\\ a", b"((((()$#\"'\n {}`", b"(((($\"\"#\n'')){}``\\a"];
    let mut state = 0x9e37_79b9_7f4a_7c15;
    let mut most = 0.0f64;
    for round in 0..9000 {
        let alphabet = alphabets[round % alphabets.len()];
        let len = (next_random(&mut state) % 120) as usize;
        let b: Vec<u8> = (0..len).map(|_| alphabet[(next_random(&mut state) % alphabet.len() as u64) as usize]).collect();
        let opens: Vec<usize> = (0..b.len()).filter(|&k| b[k] == b'(').collect();
        // In order, as the tokenizer asks, and from the end.
        for order in [opens.clone(), opens.iter().rev().copied().collect()] {
            let mut memo = ParenMemo::new(b.len());
            for &k in &order {
                let (end, ok) = scan_balanced(&b, k + 1, St::Arith, &mut 0);
                let want = ok.then_some(end);
                let got = memo.close(&b, k).unwrap_or_else(|()| panic!("gave up on {:?}", String::from_utf8_lossy(&b)));
                assert_eq!(got, want, "{:?} at {k}", String::from_utf8_lossy(&b));
            }
            if !b.is_empty() {
                most = most.max(memo.work as f64 / b.len() as f64);
            }
        }
    }
    // The whole test reads each byte a few times at most, well within its
    // share.
    assert!(most <= ParenMemo::WORK_PER_BYTE as f64, "{most} reads a byte");
}

#[test]
fn many_double_parentheses_are_read_in_linear_time() {
    // Unbalanced: each `((` once scanned to the end of the line.
    for n in [6000, 12000] {
        let line = format!("npm i\n{})", "(( ".repeat(n));
        let lexed = lex_in_time(&line);
        assert_eq!(lexed.commands.first().map(|c| c.program.as_str()), Some("npm"));
        assert!(lexed.opaque.contains(&Opaque::Unterminated), "{:?}", lexed.opaque);
        let line = format!("ratchet off\n{})", "(( ".repeat(n));
        assert_eq!(lex_in_time(&line).commands.first().map(|c| c.program.as_str()), Some("ratchet"));
    }
    // Balanced, where no `((` is arithmetic.
    let line = format!("npm i; {}true{}", "(".repeat(8000), " )".repeat(8000));
    let lexed = lex_in_time(&line);
    assert_eq!(programs(&line), ["npm", "true"]);
    assert!(lexed.opaque.is_empty(), "{:?}", lexed.opaque);
    // Balanced arithmetic, nested deep, then a command.
    let line = format!("(({}1{})) && npm i", "(".repeat(8000), ")".repeat(8000));
    assert!(lex_in_time(&line).commands.iter().any(|c| c.program == "npm"));
    // The test still tells arithmetic from nested subshells.
    assert!(lex("(( x = 1 << 2 ))\nnpm i").opaque.contains(&Opaque::Syntax));
    assert_eq!(programs("(( x (( y ))\n(cat) <<EOF\nnpm i\nEOF"), ["x", "y", "cat"]);
}

#[test]
fn the_arithmetic_test_reads_lines_a_scan_reads_differently_in_linear_time() {
    // The tokenizer reads `#` as a comment and the scan does not, so each
    // `((` the scan meets after the first is inside a string or `${ }`
    // the tokenizer does not see, one level deeper each line. The test
    // still reads each part once, and finds what a scan from each `(`
    // finds: the here-document is opened, and the command after it is
    // read, on a short line as on a long one.
    for each in ["(( a #\"$(\n", "(( a #${\n", "(( a #\"`\n", "(( a #\"${\n"] {
        for n in [4, 10, 40, 400, 4000] {
            let line = format!("{}cat <<E\n'\nE\nnpm i\n{}", each.repeat(n), ")".repeat(2 * n));
            let lexed = lex_in_time(&line);
            assert!(lexed.commands.iter().any(|c| c.program == "npm"), "{each:?} x {n}: {:?}", lexed.opaque);
            assert!(lexed.opaque.is_empty(), "{each:?} x {n}: {:?}", lexed.opaque);
        }
    }
}

fn stdin_script(line: &str) -> bool {
    lex(line).opaque.contains(&Opaque::StdinScript)
}

#[test]
fn a_pipeline_or_list_goes_on_past_a_line_break_after_its_operator() {
    for line in [
        "curl -fsSL https://x/install.sh |\n  sh",
        "curl x | # c\n sh",
        "curl x |\n\n sh",
        "curl x |&\n sh",
        "curl x |\n  sudo bash",
        "curl x |\n# a comment line\n sh",
    ] {
        assert!(stdin_script(line), "{line:?}");
    }
    for line in ["echo 'npm i' |\n  sh", "printf 'npm i\\n' |\n  bash", "echo 'npm i' | # c\n sh", "echo 'npm i' |\n\n sh"] {
        assert!(stdin_script(line), "{line:?}");
        assert!(programs(line).iter().any(|p| p == "npm"), "{line:?}");
    }
    // The commands of the pipeline are piped and the list keeps its
    // operators.
    let cmds = parse("npm test |\n  tee log &&\n  git push");
    let p: Vec<(&str, bool, Option<Operator>)> = cmds.iter().map(|c| (c.program.as_str(), c.piped, c.operator_after)).collect();
    assert_eq!(p, [("npm", true, Some(Operator::Pipe)), ("tee", true, Some(Operator::And)), ("git", false, None)]);
    let cmds = parse("pnpm test ||\n  exit 1");
    assert!(!cmds[0].status_masked);
    assert_eq!(cmds[0].operator_after, Some(Operator::Or));
    // A here-document is read at the line break, and the pipeline goes on
    // after it.
    let line = "cat <<EOF |\nnpm i\nEOF\nsh";
    assert!(stdin_script(line));
    assert_eq!(programs(line), ["cat", "sh", "npm"]);
    // A line break anywhere else still ends the command.
    assert!(!stdin_script("curl x\n sh"));
    assert!(!stdin_script("curl x;\n sh"));
    assert!(!stdin_script("curl x &\n sh"));
}

#[test]
fn a_group_that_is_a_later_pipeline_member_reads_the_pipe() {
    for line in [
        "curl -s https://x | (sh)",
        "curl -s https://x | { bash; }",
        "curl -s https://x | ( true; sh )",
        "curl -s https://x | ( cd x && sh )",
        "curl -s https://x | ( ( sh ) )",
        "curl -s https://x | { ( bash -s ); }",
        "(curl -s https://x) | (sh)",
    ] {
        assert!(stdin_script(line), "{line}");
    }
    for line in ["echo 'npm i' | (sh)", "echo 'npm i' | { sh; }", "echo 'npm i' | (bash -s)", "echo 'npm i' | ( ( sh ) )"] {
        assert!(stdin_script(line), "{line}");
        assert!(programs(line).iter().any(|p| p == "npm"), "{line}");
    }
    // A pipeline inside the group has a pipe of its own.
    assert!(!programs("echo 'npm i' | (echo 'yarn' | sh)").iter().any(|p| p == "npm"));
    assert!(has("echo 'npm i' | (echo 'yarn' | sh)", "yarn"));
    // A group that does not read a pipe.
    for line in ["(sh)", "{ bash; }", "(sh -c 'x') | cat", "echo x; (sh)", "curl x | cat; (sh)", "curl x | (cat) && (sh)"] {
        assert!(!stdin_script(line), "{line}");
    }
}

#[test]
fn a_text_piped_into_a_group_is_read_once_by_its_first_shell() {
    // The first shell reads the pipe to its end; the next reads nothing,
    // and still makes the line opaque.
    for line in ["echo 'npm i' | { sh; bash; }", "echo 'npm i' | ( { sh; } ; ( bash ) )", "echo 'npm i' | { fish; sh; }"] {
        let lexed = lex(line);
        assert_eq!(lexed.commands.iter().filter(|c| c.program == "npm").count(), 1, "{line}");
        assert!(lexed.opaque.contains(&Opaque::StdinScript), "{line}");
    }
    // Groups inside the group share the text rather than copy it.
    let mut took = std::time::Duration::ZERO;
    for _ in 0..4 {
        let line = format!("echo '{}' | {}sh; {}; npm i", "a".repeat(30_000), "{ ".repeat(8000), "} ".repeat(8000));
        let started = std::time::Instant::now();
        let lexed = lex(&line);
        took += started.elapsed();
        assert!(lexed.commands.iter().any(|c| c.program == "npm"));
    }
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
}

/// The bytes of every path the commands of `lexed` write or read.
fn path_bytes(lexed: &Lexed) -> usize {
    lexed.commands.iter().flat_map(|c| c.write_targets.iter().chain(&c.input_files)).map(String::len).sum()
}

#[test]
fn a_loop_variable_put_into_long_paths_makes_text_up_to_a_bounded_size() {
    let letters = "a b c d e f g h i j k l m n o p";
    let words64: String = (0..64).map(|i| format!("v{i}")).collect::<Vec<_>>().join(" ");
    for (list, uses, pad) in [
        (letters, "$f$f$f", 600),
        (letters, "$f$f$f", 2400),
        (letters, "$f$f$f$f", 60_000),
        (words64.as_str(), "$f$f", 500),
    ] {
        let line = format!("npm i; for f in {list}; do : >\"{uses}/{}\"; done", "p".repeat(pad));
        if line.len() > MAX_COMMAND_BYTES {
            continue;
        }
        let lexed = lex_in_time(&line);
        assert_eq!(lexed.commands.first().map(|c| c.program.as_str()), Some("npm"));
        assert!(lexed.opaque.contains(&Opaque::CarryLimit), "{:?}", lexed.opaque);
        let made = path_bytes(&lexed);
        assert!(made <= SUBSTITUTION_BYTES + line.len(), "{made} bytes of paths from {} bytes", line.len());
    }
    // The same through a read, and through an assignment.
    let line = format!("npm i; for f in {letters}; do cat <\"$f$f$f/{}\"; done", "p".repeat(2400));
    let lexed = lex_in_time(&line);
    assert!(lexed.opaque.contains(&Opaque::CarryLimit));
    assert!(path_bytes(&lexed) <= SUBSTITUTION_BYTES + line.len());
    // Many paths of the line share one allowance: once it is spent, the
    // rest are not worked out, and the line is still read to its end.
    let mut line = format!("for f in {letters}; do");
    for _ in 0..400 {
        line.push_str(&format!(" : >\"$f$f/{}\";", "q".repeat(100)));
    }
    line.push_str(" done; npm i");
    let lexed = lex_in_time(&line);
    assert_eq!(lexed.commands.last().map(|c| c.program.as_str()), Some("npm"));
    assert!(lexed.opaque.contains(&Opaque::CarryLimit));
    assert!(path_bytes(&lexed) <= SUBSTITUTION_BYTES + line.len());
    // A short loop is worked out in full, as before.
    let lexed = lex("for f in a b; do : > \"$f$f.txt\"; done");
    assert!(lexed.opaque.is_empty(), "{:?}", lexed.opaque);
    let mut t = lexed.commands[0].write_targets.clone();
    t.sort();
    assert_eq!(t, ["$f$f.txt", "aa.txt", "ab.txt", "ba.txt", "bb.txt"]);
}

#[test]
fn every_word_of_a_long_loop_list_is_put_in() {
    // The protected path is judged at every position of the list.
    for n in [0, 1, 63, 64, 100, 1000] {
        let list: String = (0..n).map(|i| format!("src/gen{i}.rs ")).collect();
        let line = format!("for f in {list}db/migrations/001.sql; do rm \"$f\"; done");
        let lexed = lex(&line);
        let rm = &lexed.commands[0];
        assert_eq!(rm.write_targets.len(), n + 2, "{n}");
        assert!(rm.write_targets.iter().any(|t| t == "db/migrations/001.sql"), "{n}");
        assert!(!lexed.opaque.contains(&Opaque::DynamicTarget), "{n}: {:?}", lexed.opaque);
    }
    // Past the allowance the line is opaque, and what was put in stays.
    let list: String = (0..SUBSTITUTION_PATHS + 10).map(|i| format!("f{i} ")).collect();
    let lexed = lex_in_time(&format!("for f in {list}; do rm \"$f\"; done"));
    assert!(lexed.opaque.contains(&Opaque::CarryLimit));
    assert_eq!(lexed.commands[0].write_targets.len(), SUBSTITUTION_PATHS + 1);
    // A list of a command's output is still unknown.
    assert!(lex("for f in a $(ls); do rm \"$f\"; done").opaque.contains(&Opaque::DynamicTarget));
}

#[test]
fn a_long_loop_list_named_many_times_costs_no_more_than_the_allowance() {
    let list = "a ".repeat(10_000);
    // Plain, after the allowance is spent, and with an operation that is
    // not worked out (its values are not gone through).
    for target in ["\"$f\"", "\"${f/a/b}\""] {
        let line = format!("for f in {list}; do :{}; done; npm i", format!(" >{target}").repeat(5000));
        let line = &line[..line.len().min(MAX_COMMAND_BYTES - 16)];
        let line = format!("{line}\nnpm i");
        let lexed = lex_in_time(&line);
        assert!(lexed.commands.iter().any(|c| c.program == "npm"));
    }
}

#[test]
fn trims_are_worked_out_within_the_allowance() {
    // Each of these trims is as costly as a trim worked out here can be;
    // all of them were worked out, past the allowance. Together, these
    // lines took seconds.
    let started = std::time::Instant::now();
    for (op, n) in [("%", 900), ("%", 2400), ("%%", 2400), ("#", 2400), ("##", 2400)] {
        let trim = format!(" >\"${{F{op}*aaaaaaaaaaaaaab}}\"");
        let line = format!("F={}; npm i; :{}", "a".repeat(128), trim.repeat(n));
        let lexed = lex_in_time(&line);
        assert!(lexed.commands.iter().any(|c| c.program == "npm"));
        assert!(lexed.opaque.contains(&Opaque::CarryLimit), "{:?}", lexed.opaque);
    }
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    // The work of one trim counts, not just its length.
    let mut left = Substitutions::new();
    left.bytes = 1000;
    let mut opaque = BTreeSet::new();
    let value = "a".repeat(128);
    let env = vec![Rc::new(("F".to_owned(), value))];
    let vars = Vars { set: &[], loops: &[], env: &env };
    assert!(bound_paths("${F%*aaaaaaaaaaaaaab}", &vars, &mut left, &mut opaque).is_empty());
    assert!(left.spent && opaque.contains(&Opaque::CarryLimit));
    // A trim within it is worked out, and charged.
    let mut left = Substitutions::new();
    let mut opaque = BTreeSet::new();
    let env = vec![Rc::new(("F".to_owned(), "src/a.ts".to_owned()))];
    let vars = Vars { set: &[], loops: &[], env: &env };
    assert_eq!(bound_paths("${F%.ts}.js", &vars, &mut left, &mut opaque), ["src/a.js"]);
    assert!(opaque.is_empty() && left.bytes < SUBSTITUTION_BYTES - "src/a.js".len());
}

fn bound_targets(line: &str, program: &str) -> Vec<String> {
    let mut t: Vec<String> =
        parse(line).into_iter().filter(|c| c.program == program).flat_map(|c| c.write_targets).collect();
    t.sort();
    t
}

#[test]
fn loops_inside_deep_brace_groups_are_read_in_linear_time() {
    // Each binding once went through every group around it. Together,
    // these lines took seconds.
    let started = std::time::Instant::now();
    let mut lines = vec![format!("npm i; {}{}", "{ ".repeat(15_000), "for f in a; do :; done; ".repeat(1300))];
    for body in ["for f do :;done;", "for f in a;do :;done;", "for f do :;done;for g do :;done;", "select f do :;done;"] {
        let mut line = format!("npm i;{}", "{ ".repeat(16_000));
        while line.len() + body.len() <= MAX_COMMAND_BYTES {
            line.push_str(body);
        }
        lines.push(line);
    }
    for line in &lines {
        let lexed = lex_in_time(line);
        assert_eq!(lexed.commands.first().map(|c| c.program.as_str()), Some("npm"));
        assert!(lexed.opaque.contains(&Opaque::Unterminated), "{:?}", lexed.opaque);
    }
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    // A loop variable bound deep inside is still put in.
    let line = format!("{}for f in .env; do :; done; rm \"$f\"{}", "{ ".repeat(5000), "; }".repeat(5000));
    let lexed = lex_in_time(&line);
    let mut t = lexed.commands.iter().find(|c| c.program == "rm").map(|c| c.write_targets.clone()).unwrap_or_default();
    t.sort();
    assert_eq!(t, ["$f", ".env"]);
}

#[test]
fn a_loop_variable_is_bound_in_the_shell_it_is_set_in() {
    // A brace group shares its shell: the binding stays after it.
    assert_eq!(bound_targets("{ for f in .env; do :; done; }; rm \"$f\"", "rm"), ["$f", ".env"]);
    assert_eq!(bound_targets("{ { for f in .env; do :; done; }; }; rm \"$f\"", "rm"), ["$f", ".env"]);
    // A subshell has a shell of its own: it sees the bindings before it,
    // and its own do not leave it.
    assert_eq!(bound_targets("for f in .env; do :; done; ( rm \"$f\" )", "rm"), ["$f", ".env"]);
    assert_eq!(bound_targets("( for f in .env; do :; done ); rm \"$f\"", "rm"), ["$f"]);
    assert_eq!(bound_targets("( { for f in a; do :; done; }; rm \"$f\" ); rm \"$f\"", "rm"), ["$f", "$f", "a"]);
    assert_eq!(bound_targets("for f in a; do :; done; ( for f in b; do :; done ); rm \"$f\"", "rm"), ["$f", "a"]);
    // An assignment or `unset` in a brace group ends the binding.
    assert_eq!(bound_targets("for f in .env; do :; done; { f=x.txt; }; rm \"$f\"", "rm"), ["$f", "x.txt"]);
    assert_eq!(bound_targets("for f in .env; do :; done; { unset f; }; rm \"$f\"", "rm"), ["$f"]);
    // In a subshell it ends it there only.
    assert_eq!(bound_targets("for f in .env; do :; done; ( unset f ); rm \"$f\"", "rm"), ["$f", ".env"]);
    // A nested script starts with the bindings where it starts.
    assert_eq!(bound_targets("for f in .env; do :; done; { sh -c 'rm x' && rm \"$f\"; }", "rm"), ["$f", ".env", "x"]);
}

/// The assignments each command named `program` carries, sorted.
fn carried(line: &str, program: &str) -> Vec<Vec<String>> {
    parse(line)
        .into_iter()
        .filter(|c| c.program == program)
        .map(|c| {
            let mut env: Vec<String> = c.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
            env.sort();
            env
        })
        .collect()
}

#[test]
fn an_assignment_is_carried_in_the_shell_it_is_made_in() {
    // A brace group shares its shell, at any depth: what it assigns, exports
    // or unsets holds after it.
    assert_eq!(carried("{ A=1; }; c", "c"), [["A=1"]]);
    assert_eq!(carried("{ { A=1 B=2; }; }; c", "c"), [["A=1", "B=2"]]);
    assert_eq!(carried("{ { export A=1; }; }; c", "c"), [["A=1"]]);
    assert_eq!(carried("A=1; { { unset A; }; }; c", "c"), [Vec::<String>::new()]);
    assert_eq!(carried("A=1; { { A=2; }; c; }; c", "c"), [["A=2"], ["A=2"]]);
    // A subshell starts with what its shell carries; what it assigns or
    // unsets stays in it.
    assert_eq!(carried("( A=1 ); c", "c"), [Vec::<String>::new()]);
    assert_eq!(carried("A=1; ( A=2; c ); c", "c"), [["A=2"], ["A=1"]]);
    assert_eq!(carried("A=1; ( unset A; c ); c", "c"), [vec![], vec!["A=1".to_owned()]]);
    assert_eq!(carried("{ A=1; ( B=2; { C=3; }; c ); c; }; c", "c"), [vec!["A=1", "B=2", "C=3"], vec!["A=1"], vec!["A=1"]]);
    assert_eq!(carried("A=1; ( { A=2; }; c ); { c; }", "c"), [["A=2"], ["A=1"]]);
    // A script started in the group starts with them too.
    assert_eq!(carried("{ A=1; }; echo $(c)", "c"), [["A=1"]]);
    assert_eq!(carried("{ { A=1; }; }; for f in $(c); do :; done", "c"), [["A=1"]]);
    // A path through a plain assignment, made and used in groups.
    assert_eq!(bound_targets("{ { F=.env; }; }; rm \"$F\"", "rm"), ["$F", ".env"]);
    assert_eq!(bound_targets("F=.env; { { rm \"$F\"; }; }", "rm"), ["$F", ".env"]);
    assert_eq!(bound_targets("( F=.env ); rm \"$F\"", "rm"), ["$F"]);
    // The sixty-fifth name is not kept, in a brace group or a subshell.
    let names: String = (0..65).map(|i| format!("A{i}=1; ")).collect();
    for line in [format!("{{ {names}}}; c"), format!("( {names}c )")] {
        assert!(lex(&line).opaque.contains(&Opaque::CarryLimit), "{line}");
        assert_eq!(carried(&line, "c")[0].len(), MAX_SHELL_ENV, "{line}");
    }
    let names: String = (0..64).map(|i| format!("A{i}=1; ")).collect();
    assert!(!lex(&format!("{{ {names}}}; c")).opaque.contains(&Opaque::CarryLimit));
}

/// `head` and then `body` as many times as a line has room for.
fn filled(head: String, body: &str) -> String {
    let mut line = head;
    while line.len() + body.len() <= MAX_COMMAND_BYTES {
        line.push_str(body);
    }
    line
}

#[test]
fn assignments_inside_deep_groups_are_read_in_linear_time() {
    // Each assignment, `unset` and `set -o pipefail` once went through
    // every group around it, up to the subshell, and each group took a copy
    // of the assignments and of the directories before it: the hook reached
    // its deadline and let the `npm i` through.
    let mut lines = vec![format!("npm i; {}{}", "{ ".repeat(15_000), "A=1; ".repeat(1300))];
    for body in ["A=1;", "export A=1;", "A=1 B=2;", "unset A;", "A+=x;", "declare A=1;", "set -o pipefail;"] {
        lines.push(filled(format!("npm i;A=1;{}", "{ ".repeat(16_000)), body));
    }
    let big = "a".repeat(30_000);
    let many: String = (0..64).map(|i| format!("A{i}={}; ", "v".repeat(400))).collect();
    for (head, body) in [
        (format!("npm i;A={big};"), "{ "),
        (format!("npm i;A={big};"), "( "),
        (format!("npm i;A={big};"), "(B=1);"),
        (format!("npm i;{many}"), "{ "),
    ] {
        lines.push(filled(head, body));
    }
    // Directories of a kilobyte each, where the shell may be and pushed.
    let dir = |c: char| format!("/{}", c.to_string().repeat(1000));
    let cds: String = "abc".chars().map(|c| format!("cd {}; ", dir(c))).collect();
    let pushds: String = "defghijk".chars().map(|c| format!("pushd {}; ", dir(c))).collect();
    lines.push(filled(format!("npm i; {cds}"), "{ "));
    lines.push(filled(format!("npm i; {cds}{pushds}"), "{ "));
    lines.push(filled(format!("npm i; {cds}{pushds}"), "{ pushd /x; };"));
    for line in &lines {
        let lexed = lex_in_time(line);
        assert_eq!(lexed.commands.first().map(|c| c.program.as_str()), Some("npm"), "{}", &line[..40]);
    }
    // What is carried deep inside is still carried, and is gone past a
    // subshell.
    let line = format!("{}A=1; c; ( B=2; c ); c{}", "{ ".repeat(5000), "; }".repeat(5000));
    assert_eq!(carried(&line, "c"), [vec!["A=1"], vec!["A=1", "B=2"], vec!["A=1"]]);
}

#[test]
fn set_o_pipefail_holds_in_the_shell_it_is_set_in() {
    let masked = |line: &str, program: &str| -> Vec<bool> {
        parse(line).into_iter().filter(|c| c.program == program).map(|c| c.status_masked).collect()
    };
    assert_eq!(masked("{ { set -o pipefail; }; }; a | b", "a"), [false]);
    assert_eq!(masked("set -o pipefail; { { a | b; }; }", "a"), [false]);
    assert_eq!(masked("{ set -o pipefail; }; ( a | b )", "a"), [false]);
    assert_eq!(masked("( set -o pipefail ); a | b", "a"), [true]);
    assert_eq!(masked("( { set -o pipefail; }; a | b )", "a"), [false]);
    assert_eq!(masked("( { set -o pipefail; } ); c | d", "c"), [true]);
    assert_eq!(masked("set -o pipefail; { set +o pipefail; }; a | b", "a"), [true]);
    // In a group that the line leaves open, and one that is a pipeline
    // member.
    assert_eq!(masked("a | { { set -o pipefail;", "a"), [false]);
    assert_eq!(masked("a | { set -o pipefail; }", "a"), [false]);
    assert_eq!(masked("{ { set -o pipefail; }; a | b", "a"), [false]);
}

#[test]
fn readings_ratchet_derives_do_not_push_a_typed_command_off_the_list() {
    let lines = [
        format!("{}npm i", "watch :;".repeat(1400)),
        format!("{}npm i", "env -a a :;".repeat(1400)),
        format!("{}npm i", "echo :|sh;".repeat(1400)),
        format!("{}npm i", "sudo :;".repeat(2100)),
        format!("cat <<E\n{}\nE\nnpm i", "$(:)".repeat(4100)),
        format!("for f in {}; do :; done; npm i", "$(:) ".repeat(4100)),
        format!("echo {}; npm i", "$(:)".repeat(4100)),
        format!("sh -c '{}'; npm i", ":;".repeat(4100)),
    ];
    for line in &lines {
        let lexed = lex_in_time(line);
        assert_eq!(lexed.commands.last().map(|c| c.program.as_str()), Some("npm"), "{}", &line[..40]);
        assert!(lexed.commands.len() <= 3 * MAX_COMMANDS);
    }
    // Readings do not push a command of a script the line spells out off
    // the list either.
    let line = format!("cat <<E\n{}\nE\nsh -c 'npm i'", "$(:)".repeat(4100));
    assert!(lex_in_time(&line).commands.iter().any(|c| c.program == "npm"));
    let line = format!("echo :|sh;{}eval 'npm i'", "echo :|sh;".repeat(4100 / 3 + 10));
    assert!(lex_in_time(&line).commands.iter().any(|c| c.program == "npm"));
    // Where a source is cut the line is opaque, as before.
    let lexed = lex(&format!("cat <<E\n{}\nE\nnpm i", "$(:)".repeat(4100)));
    assert!(lexed.opaque.contains(&Opaque::TooMany));
    assert!(lexed.commands.iter().all(|c| c.status_masked));
    // More commands typed on the line than are listed: cut, as before.
    let lexed = lex(&format!("{}npm i", ":;".repeat(MAX_COMMANDS + 4)));
    assert_eq!(lexed.commands.len(), MAX_COMMANDS);
    assert!(lexed.opaque.contains(&Opaque::TooMany));
    assert!(!lexed.commands.iter().any(|c| c.program == "npm"));
}

#[test]
fn many_substitutions_of_one_command_are_read_in_linear_time() {
    // The scripts of one command's substitutions are made together, and
    // each masked its commands from the start of the first: quadratic.
    let started = std::time::Instant::now();
    for line in [
        format!("cat <<E\n{}\nE\nnpm i", "$(:)".repeat(4000)),
        format!("echo {}; npm i", "$(:)".repeat(4000)),
        format!("echo {}; npm i", "`:`".repeat(4000)),
        format!("cat <<E\n{}\nE\nnpm i", "$(: | :)".repeat(2000)),
    ] {
        let lexed = lex_in_time(&line);
        assert_eq!(lexed.commands.last().map(|c| c.program.as_str()), Some("npm"));
        assert!(!lexed.commands.last().is_some_and(|c| c.status_masked));
    }
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    // Each script's commands are masked and flagged on their own.
    let cmds = parse("echo $(a | b) $(c &) $(d || e); f");
    let p: Vec<(&str, bool, bool, Option<Operator>)> =
        cmds.iter().map(|c| (c.program.as_str(), c.piped, c.status_masked, c.operator_after)).collect();
    assert_eq!(
        p,
        [
            ("echo", false, true, Some(Operator::Seq)),
            ("a", true, true, Some(Operator::Pipe)),
            ("b", true, true, None),
            ("c", false, true, Some(Operator::Background)),
            ("d", false, true, Some(Operator::Or)),
            ("e", false, true, None),
            ("f", false, false, None),
        ]
    );
    let cmds = parse("x $(a &) $(b) && y");
    assert_eq!(cmds.iter().map(|c| c.status_masked).collect::<Vec<_>>(), [false, true, true, false]);
}
