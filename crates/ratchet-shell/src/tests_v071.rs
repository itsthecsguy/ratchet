//! The parser fixes of 0.7.1.

use super::*;

fn programs(s: &str) -> Vec<String> {
    parse(s).into_iter().map(|c| c.program).collect()
}

#[test]
fn a_quote_or_parenthesis_in_a_here_document_hides_no_command_after_the_substitution() {
    // Each of these runs `git push` in bash 5.3.
    for body in ["Don't stop", "Fix :( in parser", "say \"hi", "1) first", "tick ` tock", "a $( b", "x ${ y", "it's :) (\nand \"more"] {
        for line in [
            format!("git commit -m \"$(cat <<'EOF'\n{body}\nEOF\n)\" && git push --force"),
            format!("git commit -m \"$(cat <<'EOF'\n{body}\nEOF\n)\"\ngit push --force"),
            format!("git commit -m $(cat <<\\EOF\n{body}\nEOF\n) && git push --force"),
            format!("git commit -m \"$(cat <<-\"EOF\"\n\t{body}\n\tEOF\n)\" && git push --force"),
            // The delimiter bash also takes, and one with a CRLF.
            format!("git commit -m \"$(cat <<'EOF'\n{body}\nEOF)\" && git push --force"),
            format!("git commit -m \"$(cat <<'EOF'\n{body}\nEOF\r\n)\" && git push --force"),
            format!("git commit -F <(cat <<'EOF'\n{body}\nEOF\n) && git push --force"),
            format!("git commit -m \"${{M:-$(cat <<'EOF'\n{body}\nEOF\n)}}\" && git push --force"),
            format!("git commit -m \"$(cat <<'A' <<'EOF' | (tr a b\n{body}\nA\n{body}\nEOF\n))\" && git push --force"),
            format!("git commit -m \"$(sed s/a/$((1 << 2))/ <<'EOF'\n{body}\nEOF\n)\" && git push --force"),
            format!("M=( $(cat <<'EOF'\n{body}\nEOF\n) ) && git push --force"),
            format!("git commit -m \"$(echo \"$(cat <<'EOF'\n{body}\nEOF\n)\" (x))\" && git push --force"),
        ] {
            let lexed = lex(&line);
            let push = lexed.commands.iter().find(|c| c.args == ["push", "--force"]);
            assert!(push.is_some(), "{line:?}: {:?}", lexed.commands);
            assert!(!lexed.opaque.contains(&Opaque::Unterminated), "{line:?}: {:?}", lexed.opaque);
            // The message is data: no word of it is a command.
            assert!(!lexed.commands.iter().any(|c| ["b", "and", "hi", "stop"].contains(&c.program.as_str())), "{line:?}");
        }
    }
}

#[test]
fn a_command_inside_the_substitution_is_still_listed() {
    // Before and after the here-document, and in one the shell expands.
    let line = "x=\"$(npm i; cat <<EOF | yarn add y\nit's $(pnpm i)\nEOF\nbun i\n)\" && git push";
    let all = programs(line);
    for program in ["npm", "yarn", "pnpm", "bun", "git"] {
        assert!(all.iter().any(|p| p == program), "{program}: {all:?}");
    }
    assert!(!lex(line).is_opaque());
    // The outer here-document's body starts after the inner substitution,
    // whose line break is not the end of its line.
    let line = "x=$(cat <<EOF $(echo\n a)\nit's\nEOF\n) && npm i";
    assert!(programs(line).iter().any(|p| p == "npm"), "{:?}", parse(line));
}

#[test]
fn a_shift_or_a_word_that_looks_like_a_here_document_is_not_taken_for_one() {
    for line in [
        "x=$(echo $((1<<2))\n) && npm i\n2",
        "x=$(echo $((1 << (2)))\n) && npm i\n2",
        "x=$(((1<<2)); echo\n) && npm i\n2",
        "x=$(echo '<<E'\n) && npm i\nE",
        "x=$(echo \"<<E\"\n) && npm i\nE",
        "x=$(echo \\<<E\n) && npm i\nF",
        "x=$(cat <<<E\n) && npm i\nE",
        // No line closes it: read as it always was, and opaque.
        "x=$(echo $[1<<2]\n) && npm i",
        "x=$(cat <<E\nbody\n) && npm i",
        "x=$(cat <<$E\nbody\n) && npm i",
    ] {
        assert!(programs(line).iter().any(|p| p == "npm"), "{line:?}: {:?}", parse(line));
    }
    assert!(lex("x=$(cat <<E\nbody\n) && npm i").opaque.contains(&Opaque::Unterminated));
    assert!(lex("x=$(cat <<E\nit's\n) && npm i").opaque.contains(&Opaque::Unterminated));
}

#[test]
fn many_here_documents_that_never_close_are_read_in_linear_time() {
    for each in ["$(a<<x\n) ", "<<x $(b\n", "$(a <<x <<x\n", "`$(a<<x\n)` ", "$((a <<x\n"] {
        let line = each.repeat(MAX_COMMAND_BYTES / each.len());
        let started = std::time::Instant::now();
        lex(&line);
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(4), "{each:?} took {took:?}");
    }
}

fn writes(line: &str) -> Vec<String> {
    parse(line).into_iter().flat_map(|c| c.write_targets).collect()
}

#[test]
fn a_quoted_double_bracket_is_a_program_and_its_redirect_a_write() {
    // bash 5.3 says `[[: command not found` and empties the file.
    for line in ["\"[[\" > .env", "\"[[\" a > .env", "\\[[ > .env", "'[['>.env"] {
        assert_eq!(writes(line), [".env"], "{line}");
    }
    assert_eq!(parse("\"[[\" < .env")[0].input_files, [".env"]);
    assert!(writes("[[ a > .env ]]").is_empty());
    assert!(writes("[[ a > .env && b < c ]]").is_empty());
    assert_eq!(writes("[[ a > b ]] > .env"), [".env"]);
}
