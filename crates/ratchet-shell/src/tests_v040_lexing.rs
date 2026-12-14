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
    // No digits: as written. A surrogate is encoded as bash encodes it,
    // which is not UTF-8.
    assert_eq!(parse("echo $'\\uzz'")[0].args, ["\\uzz"]);
    assert_eq!(parse("echo $'\\UD800x'")[0].args, ["\u{fffd}\u{fffd}\u{fffd}x"]);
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

fn targets(s: &str, program: &str) -> Vec<String> {
    let cmds = parse(s);
    cmds.into_iter().find(|c| c.program == program).map(|c| c.write_targets).unwrap_or_default()
}

#[test]
fn substitutions_in_a_loop_list_or_case_subject_are_read() {
    assert!(has("for p in $(npm ls --parseable); do echo \"$p\"; done", "npm"));
    assert!(has("for c in `npm ls`; do echo $c; done", "npm"));
    assert!(has("select x in $(npm i); do break; done", "npm"));
    assert!(has("case $(npm i) in *) ;; esac", "npm"));
    assert!(has("for f in a \"$(npm i)\" b; do :; done", "npm"));
    // They run masked, and may not run at all.
    let cmds = parse("for p in $(npm ls); do echo $p; done");
    let npm = cmds.iter().find(|c| c.program == "npm").expect("npm");
    assert!(npm.status_masked && npm.conditional && npm.depth == 1);
    // The body is read as before.
    assert_eq!(programs("for f in a b; do npm i $f; done"), ["npm"]);
    assert!(!lex("for p in $(ls); do echo $p; done").is_opaque());
}

#[test]
fn a_loop_without_in_does_not_swallow_its_body() {
    assert_eq!(programs("for x do npm i; done"), ["npm"]);
    assert_eq!(programs("select x do npm i; done"), ["npm"]);
    assert_eq!(programs("for x\ndo npm i\ndone"), ["npm"]);
    // After `in`, `do` is a word of the list.
    assert_eq!(programs("for x in a do b; do ls; done"), ["ls"]);
    // An arithmetic loop is read as before.
    assert!(has("for ((i=0;i<2;i++)); do npm i; done", "npm"));
    // A brace after the header still opens a group.
    assert!(has("for x in a b; { npm i; }", "npm"));
    assert!(has("for x in a { npm i; }", "npm"));
}

#[test]
fn a_write_target_held_in_a_loop_variable_is_each_word_of_the_list() {
    let t = targets("for f in migrations/*.sql; do sed -i \"s/x/y/\" \"$f\"; done", "sed");
    assert!(t.contains(&"migrations/*.sql".to_owned()), "{t:?}");
    // The target as typed is kept.
    assert!(t.contains(&"$f".to_owned()), "{t:?}");
    let t = targets("for f in migrations/001.sql migrations/002.sql; do echo \"-- x\" >> \"$f\"; done", "echo");
    assert!(t.contains(&"migrations/001.sql".to_owned()) && t.contains(&"migrations/002.sql".to_owned()), "{t:?}");
    let t = targets("for n in 001 002; do rm \"migrations/${n}.sql\"; done", "rm");
    assert!(t.contains(&"migrations/001.sql".to_owned()) && t.contains(&"migrations/002.sql".to_owned()), "{t:?}");
    // A typed path that already matched keeps matching.
    assert!(targets("for f in a; do rm migrations/$f; done", "rm").contains(&"migrations/$f".to_owned()));
    // Trees, and moves: both ends.
    let cmds = parse("for f in *.ts; do mv \"$f\" \"${f%.ts}.js\"; done");
    let mv = cmds.iter().find(|c| c.program == "mv").expect("mv");
    assert!(mv.write_targets.contains(&"*.ts".to_owned()) && mv.write_targets.contains(&"*.js".to_owned()), "{mv:?}");
    assert!(mv.write_trees.contains(&"*.ts".to_owned()), "{mv:?}");
    let rm = parse("for d in build dist; do rm -rf \"$d\"; done");
    assert!(rm[0].write_trees.contains(&"dist".to_owned()), "{rm:?}");
    // Through a launcher and a nested script.
    assert!(targets("for f in .env; do sudo rm \"$f\"; done", "rm").contains(&".env".to_owned()));
    assert!(targets("for f in .env; do sh -c \"rm $f\"; done", "rm").contains(&".env".to_owned()));
    // The variable keeps its words after the loop, and a group sees them.
    assert!(targets("for f in .env; do :; done; rm \"$f\"", "rm").contains(&".env".to_owned()));
    assert!(targets("for f in .env; do { echo x > \"$f\"; }; done", "echo").contains(&".env".to_owned()));
    // A loop over the arguments, and an empty list, name nothing new.
    assert_eq!(targets("for f; do rm \"$f\"; done", "rm"), ["$f", "$@"]);
    assert_eq!(targets("for f in; do rm \"$f\"; done", "rm"), ["$f"]);
    assert!(!lex("for f in a b; do rm \"$f\"; done").is_opaque());
}

#[test]
fn a_write_target_held_in_a_variable_set_earlier_on_the_line_is_its_value() {
    assert!(targets("F=.env; echo x > \"$F\"", "echo").contains(&".env".to_owned()));
    assert!(targets("export F=.env; rm $F", "rm").contains(&".env".to_owned()));
    assert!(targets("D=migrations; F=$D/001.sql; rm \"$F\"", "rm").contains(&"migrations/001.sql".to_owned()));
    assert!(parse("F=.env; cat < \"$F\"")[0].input_files.contains(&".env".to_owned()));
    // Split where the shell splits it.
    let t = targets("FILES='a.sql .env'; rm $FILES", "rm");
    assert!(t.contains(&".env".to_owned()) && t.contains(&"a.sql".to_owned()), "{t:?}");
    // A prefix assignment is not seen by the words of its own command.
    assert_eq!(targets("F=.env rm \"$F\"", "rm"), ["$F"]);
    // The latest binding wins: an assignment ends a loop's, `unset` both.
    assert!(!targets("for f in .env; do :; done; f=x; rm \"$f\"", "rm").contains(&".env".to_owned()));
    assert_eq!(targets("F=.env; unset F; rm \"$F\"", "rm"), ["$F"]);
    // Not bound on the line: as typed, and not opaque.
    assert_eq!(targets("touch \"$D/002.sql\"", "touch"), ["$D/002.sql"]);
    assert!(!lex("echo x > \"$HOME/out\"").is_opaque());
    // `/dev/null` through a variable is still not a write.
    assert_eq!(targets("OUT=/dev/null; echo x > $OUT", "echo"), ["$OUT"]);
}

#[test]
fn a_write_target_held_in_a_variable_the_line_cannot_spell_out_is_opaque() {
    let dynamic = |s: &str| lex(s).opaque.contains(&Opaque::DynamicTarget);
    assert!(dynamic("for f in $(ls migrations); do rm \"$f\"; done"));
    assert!(dynamic("f=$(mktemp x.XXXX); echo x > \"$f\""));
    assert!(dynamic("f=$(mktemp -p . -d); echo x > \"$f/a\""));
    // A new temporary path, with no template, is not in the repository.
    assert!(!dynamic("f=$(mktemp); echo x > \"$f\""));
    assert!(!dynamic("d=`mktemp -d`; cp a \"$d/\""));
    assert!(dynamic("for f in a; do rm \"${f/a/b}\"; done"));
    // The words that are spelled out are still put in.
    assert!(targets("for f in .env $(ls); do rm \"$f\"; done", "rm").contains(&".env".to_owned()));
    // Not when the variable names no path.
    assert!(!dynamic("for f in $(ls); do echo \"$f\"; done"));
    assert!(!dynamic("f=$(date); echo \"$f\" > out.txt"));
    // A value that names itself stops.
    assert!(lex("F='$F/x'; rm \"$F\"").opaque.contains(&Opaque::TooDeep));
}

fn trim(value: &str, op: &str) -> Option<String> {
    match apply_op(value, op, usize::MAX) {
        Applied::Value(trimmed, _) => Some(trimmed),
        _ => None,
    }
}

#[test]
fn trimming_a_value_works_out_shortest_and_longest_matches() {
    assert_eq!(trim("a/b.tar.gz", "%.*"), Some(String::from("a/b.tar")));
    assert_eq!(trim("a/b.tar.gz", "%%.*"), Some(String::from("a/b")));
    assert_eq!(trim("a/b/c", "#*/"), Some(String::from("b/c")));
    assert_eq!(trim("a/b/c", "##*/"), Some(String::from("c")));
    assert_eq!(trim("a/b/c", "%/*"), Some(String::from("a/b")));
    assert_eq!(trim("abc", "%x"), Some(String::from("abc")));
    assert_eq!(trim("é.ts", "%?ts"), Some(String::from("é")));
    assert_eq!(trim("abc", "/a/b"), None);
    assert_eq!(trim("abc", ":-x"), None);
    assert_eq!(trim("abc", "%[a]"), None);
}

#[test]
fn a_shift_in_an_arithmetic_command_opens_no_here_document() {
    let l = lex("(( x = 1 << 2 ))\nnpm i");
    assert!(l.commands.iter().any(|c| c.program == "npm"), "{l:?}");
    assert!(!l.opaque.contains(&Opaque::Unterminated), "{l:?}");
    // Still opaque: the arithmetic is not followed.
    assert!(l.opaque.contains(&Opaque::Syntax));
    assert!(has("(( x <<= 1 )); npm i", "npm"));
    // Nested subshells are not arithmetic, and a here-document after the
    // arithmetic is one.
    assert!(has("((npm i); (ls))", "npm"));
    assert_eq!(programs("(( x = 1 ))\ncat <<EOF\nnpm i\nEOF\nls").last().map(String::as_str), Some("ls"));
    assert!(!has("(( x = 1 ))\ncat <<EOF\nnpm i\nEOF", "npm"));
    // `$(( ))` was already arithmetic.
    assert!(has("x=$(( 1 << 2 ))\nnpm i", "npm"));
}

#[test]
fn a_command_after_an_array_element_assignment_is_read() {
    assert!(has("a[0]=x npm i", "npm"));
    assert!(has("a[i+1]+=x B=1 c[2]= npm i", "npm"));
    assert!(has("a[0]= npm i", "npm"));
    let cmds = parse("a[0]=x B=1 npm i");
    let npm = cmds.iter().find(|c| c.program == "npm").expect("npm");
    assert_eq!(npm.env, [("B".to_owned(), "1".to_owned())]);
    // On its own it assigns and runs nothing more.
    assert_eq!(programs("a[0]=x"), ["a[0]=x"]);
    assert_eq!(programs("echo a[0]=x npm"), ["echo"]);
    assert_eq!(programs("a[0] npm"), ["a[0]"]);
}

fn find<'a>(cmds: &'a [SimpleCommand], program: &str) -> &'a SimpleCommand {
    cmds.iter().find(|c| c.program == program).unwrap_or_else(|| panic!("no {program} in {cmds:?}"))
}

#[test]
fn watch_runs_its_words_through_a_shell() {
    assert!(has("watch -n 5 'npm run build'", "npm"));
    assert!(has("watch 'npm i'", "npm"));
    let cmds = parse("watch -n 5 \"npm run build && npm publish\"");
    assert!(cmds.iter().any(|c| c.text == "npm publish"), "{cmds:?}");
    assert!(has("sudo watch 'npm i'", "npm"));
    // `-d` takes a value only when attached; `-q` and `-s` take one.
    assert!(has("watch -d npm outdated", "npm"));
    assert!(has("watch -dpermanent npm outdated", "npm"));
    assert!(has("watch -q 1 npm i", "npm"));
    assert!(has("watch --equexit 1 npm i", "npm"));
    assert!(has("watch -s /tmp npm i", "npm"));
    // With `-x` the words are a command as they are.
    assert!(!has("watch -x 'npm i'", "npm"));
    assert!(has("watch -x npm i", "npm"));
    // The commands may not run, and 0.3.0's reading is kept.
    assert!(find(&parse("watch 'npm i'"), "npm").conditional);
    assert!(has("watch -d x npm i", "npm"));
    assert!(has("watch -q npm i", "npm"));
}

#[test]
fn launcher_options_that_take_a_value_are_skipped_with_it() {
    assert!(has("env -a x npm i", "npm"));
    assert!(has("env --argv0 x npm i", "npm"));
    assert!(has("env -ia x npm i", "npm"));
    assert!(has("echo a | xargs --process-slot-var X npm i", "npm"));
    // The command that runs is not conditional; 0.3.0's reading of the
    // same words is kept as one that may not run.
    let cmds = parse("env -a x npm i");
    assert!(!find(&cmds, "npm").conditional);
    assert!(find(&cmds, "x").conditional);
    assert!(has("env -a npm i", "npm"));
    assert!(has("xargs --process-slot-var npm i", "npm"));
    assert!(has("env -a x -S 'npm i'", "npm"));
}

#[test]
fn more_launchers_of_the_listed_kind_are_read() {
    assert!(has("setarch x86_64 npm i", "npm"));
    assert!(has("setarch -R npm i", "npm"));
    assert!(has("setarch x86_64 -R --uname-2.6 npm i", "npm"));
    assert_eq!(programs("setarch --list"), ["setarch"]);
    assert!(has("arch -x86_64 npm install", "npm"));
    assert!(has("arch -arch arm64 -e A=1 -d B npm i", "npm"));
    assert!(has("noglob npm i", "npm"));
    assert!(has("nocorrect npm i", "npm"));
    assert!(has("sem npm i", "npm"));
    assert!(has("sem --id build -j 2 npm i", "npm"));
    assert_eq!(programs("sem --wait"), ["sem"]);
    assert!(has("sg docker -c 'npm i'", "npm"));
    assert!(has("sg docker 'npm i'", "npm"));
    assert!(has("sg - docker -c 'npm i'", "npm"));
    // A strict rule still reads the words after them one by one.
    for p in NEW_LAUNCHERS {
        assert!(!reads_through(p), "{p}");
    }
    assert!(reads_through("env") && reads_through("watch") && reads_through("bash"));
}

fn place(line: &str, program: &str) -> (Vec<String>, bool) {
    let cmds = parse(line);
    let c = cmds.iter().rev().find(|c| c.program == program).unwrap_or_else(|| panic!("{program} in {cmds:?}"));
    (c.dirs.clone(), c.dir_unknown)
}

fn known(dirs: &[&str]) -> (Vec<String>, bool) {
    (dirs.iter().map(|d| (*d).to_owned()).collect(), false)
}

#[test]
fn a_launcher_that_changes_directory_places_its_command_there_too() {
    // Where it starts, as before, and the directory it names.
    assert_eq!(place("env -C migrations touch 002.sql", "touch"), known(&["", "migrations"]));
    assert_eq!(place("env -Cmigrations rm 001.sql", "rm"), known(&["", "migrations"]));
    assert_eq!(place("env -iC migrations rm 001.sql", "rm"), known(&["", "migrations"]));
    assert_eq!(place("env --chdir=migrations sed -i s/a/b/ 001.sql", "sed"), known(&["", "migrations"]));
    assert_eq!(place("env --chdir migrations rm 001.sql", "rm"), known(&["", "migrations"]));
    assert_eq!(place("sudo -D migrations touch 002.sql", "touch"), known(&["", "migrations"]));
    assert_eq!(place("sudo --chdir=migrations touch 002.sql", "touch"), known(&["", "migrations"]));
    assert_eq!(place("run0 --chdir=migrations touch 002.sql", "touch"), known(&["", "migrations"]));
    assert_eq!(place("run0 -D migrations touch 002.sql", "touch"), known(&["", "migrations"]));
    // Into a script it starts, through another launcher, after a `cd`.
    assert_eq!(place("env -C migrations sh -c 'echo x > 001.sql'", "echo"), known(&["", "migrations"]));
    assert_eq!(place("sudo -D migrations nice rm 001.sql", "rm"), known(&["", "migrations"]));
    assert_eq!(place("cd db && env -C migrations rm 001.sql", "rm"), known(&["db", "db/migrations"]));
    // The launcher itself runs where the line is.
    assert_eq!(place("env -C migrations touch 002.sql", "env"), known(&[]));
    // A directory the line does not spell out.
    assert_eq!(place("env -C \"$D\" rm 001.sql", "rm"), (Vec::new(), true));
    // `-u` takes a value that is not a directory.
    assert_eq!(place("env -u C rm 001.sql", "rm"), known(&[]));
    assert_eq!(place("doas -C conf rm 001.sql", "rm"), known(&[]));
}

#[test]
fn an_alias_definition_makes_the_line_opaque() {
    let syntax = |s: &str| lex(s).opaque.contains(&Opaque::Syntax);
    assert!(syntax("shopt -s expand_aliases\nalias n=npm\nn i"));
    assert!(syntax("alias n='npm i'"));
    assert!(syntax("alias ll='ls -l' n=npm"));
    // Listing or printing aliases defines none.
    assert!(!lex("alias").is_opaque());
    assert!(!lex("alias ll").is_opaque());
    assert!(!lex("alias -p").is_opaque());
}

#[test]
fn an_encoded_powershell_command_makes_the_line_opaque() {
    let syntax = |s: &str| lex(s).opaque.contains(&Opaque::Syntax);
    assert!(syntax("powershell -EncodedCommand bgBwAG0AIABpAA=="));
    assert!(syntax("powershell -enc bgBwAG0AIABpAA=="));
    assert!(syntax("pwsh -e bgBwAG0AIABpAA=="));
    assert!(syntax("pwsh -ec !!!"));
    assert!(syntax("pwsh -NoProfile -NonInteractive -EncodedCommand bgBwAG0AIABpAA=="));
    assert!(syntax("powershell.exe /EncodedCommand:bgBwAG0AIABpAA=="));
    assert!(syntax("pwsh -EncodedArguments YQA= -c 'Write-Host $args'"));
    // Other options are read as before.
    assert!(!lex("pwsh -ExecutionPolicy Bypass -c 'npm i'").is_opaque());
    assert!(has("pwsh -ExecutionPolicy Bypass -c 'npm i'", "npm"));
    assert!(!lex("powershell -NoProfile -File build.ps1").is_opaque());
}

#[test]
fn a_fixed_text_piped_into_a_shell_is_read_and_the_line_stays_opaque() {
    let stdin = |s: &str| lex(s).opaque.contains(&Opaque::StdinScript);
    for line in [
        "echo 'npm i' | sh",
        "echo npm install | bash -s",
        "printf 'npm i\\n' | bash",
        "cat <<'EOF' | bash\nnpm i\nEOF",
        "cat <<< 'npm i' | sh",
        "true && echo 'npm i' |& sh",
    ] {
        let cmds = parse(line);
        let npm = find(&cmds, "npm");
        assert!(npm.conditional, "{line}");
        assert!(stdin(line), "{line}");
    }
    // Text that is not known exactly is not read, and stays opaque.
    for line in [
        "printf 'n%s i\\n' pm | sh",
        "echo -e 'np\\x6d i' | sh",
        "echo 'np\\155 i' | sh",
        "echo \"$CMD\" | sh",
        "echo npm i >&2 | sh",
        "echo npm i | tr a b | sh",
        "echo npm i | { cat; } | sh",
        "echo npm* i | sh",
        "printf 'npm i\\n' extra | sh",
        "cat x <<< 'npm i' | sh",
    ] {
        assert!(!has(line, "npm"), "{line}");
        assert!(stdin(line), "{line}");
    }
    // The text goes to the next member only.
    assert!(!has("echo npm i; sh", "npm"));
    assert!(!has("echo npm i | cat && cat | sh", "npm"));
    assert!(!has("echo npm i | (cat); (true) | sh", "npm"));
    assert!(!has("echo npm i | { cat; } && { true; } | sh", "npm"));
}
