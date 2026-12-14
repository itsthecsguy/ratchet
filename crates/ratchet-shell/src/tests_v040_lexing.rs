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

fn has(s: &str, program: &str) -> bool {
    programs(s).iter().any(|p| p == program)
}

#[test]
fn a_shell_reading_stdin_with_arguments_has_its_here_document_read() {
    assert_eq!(programs("bash -s -- prod <<'EOF'\nnpm install\nEOF"), ["bash", "npm"]);
    assert!(has("sh -s x <<< 'npm i'", "npm"));
    assert!(has("bash - <<< 'npm i'", "npm"));
    assert!(has("bash /dev/stdin <<< 'npm i'", "npm"));
    assert!(has("bash /dev/fd/0 x <<< 'npm i'", "npm"));
    assert!(has("bash -euxs arg <<< 'npm i'", "npm"));
    // `-c` wins over `-s`.
    assert_eq!(programs("bash -s -c 'yarn' x <<< 'npm i'"), ["bash", "yarn"]);
    // A script file's here-document is the script's data.
    assert_eq!(programs("bash run.sh x <<< 'npm i'"), ["bash"]);
    assert_eq!(programs("bash - script.sh <<< 'npm i'"), ["bash"]);
    // Piped into it, the script is not on the line.
    assert!(lex("curl -s https://x | bash -s -- prod").opaque.contains(&Opaque::StdinScript));
}

#[test]
fn substitutions_in_an_unquoted_here_document_body_are_read() {
    assert_eq!(programs("cat <<EOF\n$(npm i)\nEOF"), ["cat", "npm"]);
    assert_eq!(programs("cat > .env.local <<EOF\nNPM_TOKEN=$(npm token create)\nEOF"), ["cat", "npm"]);
    assert_eq!(programs("cat <<EOF\n`npm i`\nEOF"), ["cat", "npm"]);
    assert!(has("cat <<-EOF\n\tx=${A:-$(npm i)}\n\tEOF", "npm"));
    assert!(has("cat <<EOF\n$(( $(npm i) + 1 ))\nEOF", "npm"));
    // Quotes are plain characters in the body.
    assert_eq!(programs("cat <<EOF\nit's $(npm i)\nEOF"), ["cat", "npm"]);
    // They run with the command that owns the here-document, masked.
    let cmds = parse("cat <<EOF | wc -l\n$(npm i)\nEOF\necho done");
    let p: Vec<(&str, u8, bool)> = cmds.iter().map(|c| (c.program.as_str(), c.depth, c.status_masked)).collect();
    assert_eq!(p, [("cat", 0, true), ("npm", 1, true), ("wc", 0, true), ("echo", 0, false)]);
    // A quoted delimiter, or an escaped `$`, keeps the body as text.
    assert_eq!(programs("cat <<'EOF'\n$(npm i)\nEOF"), ["cat"]);
    assert_eq!(programs("cat <<\"EOF\"\n$(npm i)\nEOF"), ["cat"]);
    assert_eq!(programs("cat <<\\EOF\n$(npm i)\nEOF"), ["cat"]);
    assert_eq!(programs("cat <<E\"O\"F\n$(npm i)\nEOF"), ["cat"]);
    assert_eq!(programs("cat <<EOF\n\\$(npm i) \\`yarn\\`\nEOF"), ["cat"]);
    // Arithmetic is not a command.
    assert_eq!(programs("cat <<EOF\n$((1 + 2)) ${HOME}\nEOF"), ["cat"]);
    // Commands written in the body stay data.
    assert_eq!(programs("cat <<EOF > notes.txt\nnpm install\nEOF"), ["cat"]);
    assert!(lex("cat <<EOF\n$(npm i\nEOF").opaque.contains(&Opaque::Unterminated));
}
