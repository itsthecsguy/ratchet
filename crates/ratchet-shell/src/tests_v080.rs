//! The parser fixes of 0.8.0.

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
fn a_comment_in_a_substitution_opens_nothing() {
    // Each of these runs `git push` in bash 5.3, and has a later line that
    // would close the here-document the comment seems to open.
    for (comment, after_opener) in [
        ("# same form as cat <<EOF below", "\n  "),
        ("# see <<EOF", "ls "),
        ("# see <<EOF", ""),
        ("# see <<EOF", "( "),
        ("# see <<EOF", "ls;"),
        ("# see <<EOF", "ls \\\n"),
        ("# don't\n# can't <<EOF", "ls "),
        ("# don't", "ls "),
        ("# say \"hi", "ls "),
        ("# :) `", "ls "),
        ("# a $(b ${c", "ls "),
    ] {
        let close = if after_opener == "( " { "\n))" } else { "\n)" };
        let after = "\ncat > notes.md <<EOF\nhi\nEOF";
        for line in [
            format!("x=\"$({after_opener}{comment}{close}\" && git push --force{after}"),
            format!("x=$({after_opener}{comment}{close}\ngit push --force{after}"),
            format!("x=\"${{M:-$({after_opener}{comment}{close}}}\"\ngit push --force{after}"),
            format!("diff a <({after_opener}{comment}{close}\ngit push --force{after}"),
        ] {
            let lexed = lex(&line);
            assert!(lexed.commands.iter().any(|c| c.args == ["push", "--force"]), "{line:?}: {:?}", lexed.commands);
            assert_eq!(writes(&line), ["notes.md"], "{line:?}");
            assert!(!lexed.opaque.contains(&Opaque::Unterminated), "{line:?}: {:?}", lexed.opaque);
        }
    }
    let line = "files=(\n  a.txt # don't, see <<EOF\n)\ngit push --force origin\ncat > notes.md <<EOF\nx\nEOF";
    assert!(programs(line).iter().any(|p| p == "git"), "{:?}", parse(line));
    assert_eq!(writes(line), ["notes.md"]);
    assert!(!lex(line).is_opaque());
    // The here-document of a line with a comment is still one.
    let line = "x=$(cat <<EOF # it's\nit's\nEOF\n) && npm i";
    assert!(runs_npm(line), "{:?}", parse(line));
}

#[test]
fn a_hash_inside_a_word_starts_no_comment() {
    for line in [
        "x=$(echo a#b) && npm i",
        "x=$(echo $#) && npm i",
        "x=$(echo ${#a}) && npm i",
        "x=$(echo \\#b) && npm i",
        "x=$(echo \\ #b) && npm i",
        "x=$(echo a\\\n#b) && npm i",
        "x=$(echo \"a\"#b) && npm i",
        "x=$(echo $(ls)#b) && npm i",
        "x=$(echo $((16 #b))) && npm i",
        "x=(*(#qN)) && npm i",
        "x=(@(#a|b)) && npm i",
    ] {
        assert!(runs_npm(line), "{line:?}: {:?}", parse(line));
        assert!(!lex(line).opaque.contains(&Opaque::Unterminated), "{line:?}");
    }
}

#[test]
fn a_substitution_that_only_closes_in_a_comment_hides_nothing_and_is_opaque() {
    // bash refuses these; zsh reads `(#i)` as a flag of the pattern.
    for line in ["x=$(echo a #b) && npm i", "x=$(ls (#i)foo*) && npm i", "x=(a #b) && npm i"] {
        assert!(runs_npm(line), "{line:?}: {:?}", parse(line));
        assert!(lex(line).opaque.contains(&Opaque::Unterminated), "{line:?}");
    }
}

#[test]
fn a_here_document_closed_right_before_the_parenthesis_of_a_group_hides_nothing() {
    // Each of these runs `npm` and `yarn` in bash 5.3.
    for line in [
        "x=\"$( (cat <<'EOF'\nit's 1)\nEOF) | npm i\n)\" && yarn add y",
        "x=$( (cat <<-EOF\n\t1) first\n\tEOF) && npm i\n)\nyarn add y",
        "x=$( (cat <<A <<B\n:(\nA\nB) ; npm i\n)\nyarn add y",
    ] {
        let all = programs(line);
        assert!(all.iter().any(|p| p == "npm") && all.iter().any(|p| p == "yarn"), "{line:?}: {all:?}");
        assert!(!all.iter().any(|p| p == "first" || p == "1"), "{line:?}: {all:?}");
        assert!(lex(line).opaque.contains(&Opaque::Unterminated), "{line:?}");
    }
    // A line that closes it comes first.
    assert_eq!(programs("cat <<EOF\nEOF) npm i\nEOF\nyarn"), ["cat", "yarn"]);
}

#[test]
fn a_here_document_ends_with_the_substitution_it_is_in() {
    // bash 5.3 ends the first one at its `)`, so the line break in the
    // second substitution starts no body, and the last line closes nothing.
    let line = b"echo $(cat <<A) $(echo\n)) && npm i\ncat <<A\nhi\nA\n";
    assert_eq!(scan_balanced(line, 0, St::Subst, &mut 0), (24, true));
}

#[test]
fn many_here_documents_that_never_close_are_read_in_linear_time() {
    for each in ["$(a<<x\n) ", "<<x $(b\n", "$(a <<x <<x\n", "`$(a<<x\n)` ", "$((a <<x\n", "$(a #)\n", "$(a # <<x) ", "x=(#)\n", "$(((((((#", "a<<E\nE)\n", "a<<E <<E\nE)\n", "a=(", "a=($(", "a=(;", "a=(;) ", "a=(x(;", "a=(\n;`b` ", "a=( `b` ) ", "a=(x('", "$((a) ", "$((a);$((", "\"$((a)", "a=($((b) ) ) "] {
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

fn runs_npm(line: &str) -> bool {
    programs(line).iter().any(|p| p == "npm")
}

#[test]
fn powershell_takes_a_switch_by_its_start() {
    for line in [
        "powershell -Exec Bypass -Command \"npm i\"",
        "powershell -NoProfile -Exec Bypass -c \"npm i\"",
        "pwsh -ex bypass -c \"npm i\"",
        "pwsh -Win Hidden -Command \"npm i\"",
        "pwsh -wo sub -c \"npm i\"",
        "pwsh -o Text -inp Text -config x -settings a.json -co \"npm i\"",
        "pwsh /ex bypass /c \"npm i\"",
        "powershell -v 5.1 -ep Bypass -c \"npm i\"",
    ] {
        assert!(runs_npm(line), "{line}: {:?}", parse(line));
        assert!(!lex(line).is_opaque(), "{line}");
    }
    // `-File`, also by its start, names a script, and what follows are its
    // arguments; a switch with no value takes no word.
    for line in ["pwsh -File x.ps1 npm i", "powershell -fi x.ps1 npm i", "powershell -f npm i", "pwsh -NonI -NoL -f x.ps1 -c npm"] {
        assert!(!runs_npm(line), "{line}: {:?}", parse(line));
    }
    assert!(runs_npm("pwsh -NoP -NonI -Interactive -c 'npm i'"));
}

#[test]
fn windows_powershell_runs_the_words_after_its_switches() {
    for line in ["powershell npm i", "powershell \"npm i\"", "powershell.exe -NoProfile -ex Bypass npm i", "powershell npm run build:x"] {
        assert!(runs_npm(line), "{line}: {:?}", parse(line));
    }
    assert_eq!(programs("powershell ./build.ps1 npm"), ["powershell", "build.ps1"]);
    // A file to PowerShell 6 and later.
    assert_eq!(programs("pwsh npm i"), ["pwsh"]);
    assert_eq!(programs("powershell -NoProfile"), ["powershell"]);
}

#[test]
fn cmd_takes_its_switch_with_two_slashes() {
    for line in ["cmd //c npm i", "cmd.exe //C \"npm i\"", "cmd //d //s //c npm i", "cmd //k npm i", "cmd /c npm i"] {
        assert!(runs_npm(line), "{line}: {:?}", parse(line));
    }
    assert_eq!(programs("cmd //x npm i"), ["cmd"]);
    assert_eq!(programs("cmd ///c npm i"), ["cmd"]);
}

#[test]
fn a_value_attached_to_a_copy_option_is_not_read_as_more_options() {
    for line in [
        "install -oroot -m600 tmpl .env",
        "install -oroot tmpl .env",
        "install -odaemon -gadm tmpl .env",
        "install -Dm600 -ostaff tmpl .env",
        "cp -S.bat tmpl .env",
        "cp -fS.test tmpl .env",
        "mv -S .bat tmpl .env",
        "ln -sfS.orig tmpl .env",
        "cp -S.bat -t . a/.env",
    ] {
        assert!(writes(line).iter().any(|t| t == ".env"), "{line}: {:?}", writes(line));
    }
    // `-t` is still the directory, wherever the cluster has it.
    for line in ["cp -t db a.sql", "cp -tdb a.sql", "cp -rt db a.sql", "install -m600 -Dtdb a.sql", "install -Dt db -oroot a.sql", "ln -sfvtdb a.sql"] {
        assert_eq!(writes(line), ["db/a.sql"], "{line}");
    }
    assert!(writes("install -d a b").is_empty());
    assert!(writes("install -dm755 a b").is_empty());
    // `-S.sl` makes no link.
    assert!(!lex("cp -S.sl a b && cat b").is_opaque());
}

#[test]
fn a_value_attached_to_a_git_option_takes_no_path_with_it() {
    for line in [
        "git restore -sdocs .env",
        "git restore -sorigin/releases .env",
        "git restore -s docs .env",
        "git restore -qs docs .env",
        "git restore -sHEAD .env",
        "git clean -fe.cache .env",
        "git clean -fe .cache .env",
    ] {
        assert_eq!(writes(line), [".env"], "{line}");
    }
    assert_eq!(writes("git checkout -bBB main .env"), [".env"]);
}

#[test]
fn wget_takes_the_option_that_names_the_file_by_its_start() {
    for line in [
        "wget --output-doc=.env https://x/y",
        "wget --output-doc .env https://x/y",
        "wget --output-d .env https://x/y",
        "wget --output-document=.env https://x/y",
        "wget --directory-pre=. https://x/.env",
        "wget --directory . https://x/.env",
    ] {
        assert_eq!(writes(line), [".env"], "{line}");
    }
    // The log, and what curl refuses.
    assert_eq!(writes("wget --output-file=log https://x/y"), ["y"]);
    assert!(writes("curl --output-doc .env https://x/y").is_empty());
    assert_eq!(writes("curl --output-dir d -O https://x/y"), ["d/y"]);
}

#[test]
fn sed_takes_a_long_option_by_its_start() {
    // Each of these edits `.env` with GNU sed 4.10.
    for line in [
        "sed --in-pl s/a/b/ .env",
        "sed --i=.bak s/a/b/ .env",
        "sed -i --expr=s/a/b/ .env",
        "sed -i --expr s/a/b/ .env",
        "sed --in-pl --fi=x.sed .env",
        "sed --in-place --expression=s/a/b/ .env",
    ] {
        assert_eq!(writes(line), [".env"], "{line}");
    }
    // `--f` could be `--follow-symlinks`: sed stops.
    for line in ["sed --expr=s/a/b/ .env", "sed --quiet p .env", "sed --in-pl"] {
        assert!(writes(line).is_empty(), "{line}");
    }
}

#[test]
fn a_command_that_makes_the_elements_of_an_array_is_listed() {
    // Each of these runs `npm i` in bash 5.3 (the pattern with `extglob`),
    // and the last one in zsh.
    for line in [
        "files=( $(npm i) )",
        "files=($(npm i))",
        "files+=( a $(npm i) b )",
        "files=( `npm i` )",
        "files=( \"$(npm i)\" )",
        "files=( [0]=$(npm i) [1]=b )",
        "files=( <(npm i) )",
        "files=(\n  a.txt # it's one\n  $(npm i)\n)",
        "declare -a files=( $(npm i) )",
        "local -A files=( [a]=$(npm i) )",
        "x=$(files=( $(npm i) ))",
        "files=( $(cat <<'EOF'\nit's :(\nEOF\n) $(npm i) )",
        "files=(@(#a|$(npm i)))",
        "files=(*(#qN) $(npm i))",
        "files=( =(npm i) )",
    ] {
        assert!(runs_npm(line), "{line:?}: {:?}", parse(line));
        assert!(!lex(line).is_opaque(), "{line:?}: {:?}", lex(line).opaque);
        assert!(parse(line).iter().all(|c| c.program != "npm" || (c.status_masked && c.args == ["i"])), "{line:?}");
    }
    // The elements are data.
    for line in ["files=(npm i)", "files=( '$(npm i)' )", "files=( \\$\\(npm i\\) )", "files=(a # $(npm i)\n)", "files=( $((npm + i)) )", "files=(@(npm i|a;b|c&d) !(x))"] {
        assert!(!runs_npm(line), "{line:?}: {:?}", parse(line));
        assert!(!lex(line).is_opaque(), "{line:?}: {:?}", lex(line).opaque);
    }
    assert!(runs_npm("files=( ${x:-$(npm i)} )"));
    assert!(lex("files=( $($cmd) )").opaque.contains(&Opaque::DynamicProgram));
    assert_eq!(programs("files=( $(ls) ) && npm i"), ["ls", "npm"]);
    // bash 5.3 refuses the first line of each and runs the others.
    for error in ["b && c", "b; c", "b (c", "b | c", "b & c", "b > c", "b < c", "`ls` <<< c"] {
        let line = format!("files=(a {error}\nnpm i\n)");
        assert!(runs_npm(&line) && lex(&line).opaque.contains(&Opaque::Syntax), "{line:?}: {:?}", parse(&line));
    }
}

#[test]
fn a_group_right_after_the_parenthesis_of_a_substitution_is_no_arithmetic() {
    // Each of these runs `npm i` in bash 5.3.
    for line in [
        "x=$((npm i); ls)",
        "x=$((npm i) )",
        "x=$((ls) && (npm i))",
        "x=$( ((npm i); ls))",
        "echo \"$((npm i); ls)\"",
        "echo $((cat <<'EOF'\nit's 1)\nEOF\n) | npm i)",
        "echo $((ls # it's\n); npm i)",
        "echo ${x:-$((npm i); ls)}",
        "echo $((1 + $((npm i); echo 2)))",
        "echo $(echo $((npm i); ls))",
        "cat <<EOF\n$((npm i); ls)\nEOF",
        "cat <<EOF\n$((1 + $((npm i); echo 2)))\nEOF",
        "echo $((ls); echo a) && npm i",
        "echo $((1 + 2) ) && npm i",
        "files=( $((npm i); ls) )",
    ] {
        assert!(runs_npm(line), "{line:?}: {:?}", parse(line));
        assert!(!lex(line).opaque.contains(&Opaque::Unterminated), "{line:?}: {:?}", lex(line).opaque);
    }
    // Arithmetic, however it is grouped, names no command.
    for sum in ["(a+b) * 2", "2 * (a+b)", "(a) + (b)", "((a+b))", "(a << 2) | (b >> 1)", "\n (a+b)\n * 2\n", "16#ff + ${#a}", "(1 + 2) ? (a) : (b)", "a[(1)]"] {
        for line in [format!("x=$(({sum}))"), format!("x=$(( {sum} ))"), format!("echo \"$(({sum}))\" | cat"), format!("cat <<EOF\n$(( {sum} ))\nEOF")] {
            assert!(parse(&line).iter().all(|c| ["echo", "cat"].contains(&c.program.as_str())), "{line:?}: {:?}", parse(&line));
            assert!(!lex(&line).is_opaque(), "{line:?}: {:?}", lex(&line).opaque);
        }
    }
    // Never closed: opaque, whatever it is.
    for line in ["x=$((npm i); ls", "x=$((1 + 2)", "x=$((1 + 2"] {
        assert!(lex(line).opaque.contains(&Opaque::Unterminated), "{line:?}");
    }
}

/// The words of the commands that run for sure, past the first.
fn started(line: &str) -> Vec<String> {
    parse(line).into_iter().skip(1).filter(|c| !c.conditional).map(|c| c.text).collect()
}

#[test]
fn a_launcher_takes_the_value_of_an_option_cut_short() {
    // GNU coreutils 9.12, util-linux 2.42, systemd 262, strace.
    for line in [
        "timeout --kill 1 5 npm i",
        "timeout --s KILL --k=1 5 npm i",
        "timeout --foreground --sig KILL 5 npm i",
        "nice --adj 5 npm i",
        "stdbuf --out L --err 0 npm i",
        "env --env0-f vars npm i",
        "env --env0-from vars npm i",
        "sudo --us root npm i",
        "chroot --user a:b / npm i",
        "ionice --class 3 npm i",
        "ionice --classd 3 npm i",
        "flock --time 5 lock npm i",
        "flock --conf 5 lock npm i",
        "unshare --setu 0 npm i",
        "setpriv --reu 1 --clear-groups npm i",
        "systemd-run --prop A=b --user npm i",
        "run0 --un x --pty npm i",
        "runuser --us root npm i",
        "strace --summary --outp f npm i",
        "strace --stack-trace --tr=file npm i",
        "time --form %e npm i",
    ] {
        assert_eq!(started(line), ["npm i"], "{line}: {:?}", parse(line));
    }
    for line in ["nice --adj 5 timeout --kill 1 5 npm i", "xargs --max-a 1 timeout --k 1 5 npm i"] {
        assert!(parse(line).iter().any(|c| c.text == "npm i"), "{line}: {:?}", parse(line));
    }
    // The options whose value is the command itself.
    for line in [
        "su --comm 'npm i' me",
        "su --sh /bin/sh me --c='npm i'",
        "runuser --comm='npm i' me",
        "script --comm 'npm i' log",
        "script --log-o x --comm 'npm i'",
        "watch --int 5 npm i",
        "watch --ex --int 5 npm i",
        "parallel --retri 3 npm i",
        "parallel --group --tag npm i",
        "sem --semaphoren x npm i",
    ] {
        assert!(parse(line).iter().any(|c| c.text == "npm i"), "{line}: {:?}", parse(line));
    }
    assert!(runs_npm("fish --comm 'npm i'") && runs_npm("fish --init='npm i' --command ls"));
    // What was read before is still read, as a command that may not run.
    let line = "timeout --kill 1 5 npm i";
    assert!(parse(line).iter().any(|c| c.text == "5 npm i" && c.conditional), "{:?}", parse(line));
}

#[test]
fn xargs_takes_an_optional_value_only_after_an_equals_sign() {
    for line in ["xargs --eof npm i", "xargs --max-lines npm i", "xargs --max-l npm i", "xargs --replace npm i", "xargs --eof=E --max-lines=2 npm i", "xargs --max-args 1 npm i", "xargs --delim , npm i"] {
        let npm = parse(line).into_iter().find(|c| c.program == "npm");
        assert_eq!(npm.map(|c| c.text), Some("npm i".to_owned()), "{line}: {:?}", parse(line));
    }
    // GNU xargs runs `3` here; the reading before is kept.
    assert_eq!(programs("xargs --max-lines 3 npm i"), ["xargs", "3", "npm"]);
}

#[test]
fn an_option_in_full_is_not_a_longer_one_that_starts_with_it() {
    for (program, options) in GETOPT_LONG {
        assert!(options.windows(2).all(|w| w[0] < w[1]), "{program}: not sorted");
        for option in *options {
            assert_eq!(full_long_option(program, &[], option), *option, "{program}");
        }
        for l in LAUNCHERS.iter().filter(|l| l.name == *program) {
            assert!(l.val_long.iter().all(|v| options.contains(v)), "{program}");
        }
    }
    for l in LAUNCHERS {
        for option in l.val_long {
            assert_eq!(full_long_option(l.name, l.val_long, option), *option, "{}", l.name);
        }
    }
    for (program, flag) in COMPLETE_FLAGS {
        assert_eq!(full_long_option(program, &["--strip-program", "--summary-columns"], flag), *flag, "{program}");
    }
    assert_eq!(writes("install --strip a .env"), [".env"]);
    assert_eq!(writes("install --strip-p x a .env"), [".env"]);
    assert_eq!(started("strace --summary npm i"), ["npm i"]);
    assert_eq!(started("strace --summary-c time npm i"), ["npm i"]);
}

#[test]
fn a_file_command_takes_a_long_option_by_its_start() {
    let trees = |line: &str| -> Vec<String> { parse(line).into_iter().flat_map(|c| c.write_trees).collect() };
    for line in ["rm --recurs migrations", "rm --r --forc migrations", "rm --recursive migrations"] {
        assert_eq!(trees(line), ["migrations"], "{line}");
    }
    assert!(trees("rm --forc migrations").is_empty());
    assert_eq!(trees("cp --recurs a migrations"), ["migrations"]);
    assert_eq!(trees("cp --arch a migrations"), ["migrations"]);
    for line in [
        "cp --target-dir=migrations a",
        "cp --target-dir migrations a",
        "cp --t migrations x/a",
        "ln --sym --targ=migrations a",
        "install --mo 600 --target-d migrations a",
        "cp --suff .bak --target-directory migrations a",
    ] {
        assert_eq!(writes(line), ["migrations/a"], "{line}");
    }
    assert_eq!(writes("mv --targ=migrations a"), ["a", "migrations/a"]);
    for line in [
        "cp --suf .bak tmpl .env",
        "install --own root --gr adm --mode 600 tmpl .env",
        "install --context tmpl .env",
        "cp --sparse always tmpl .env",
        "cp --no-pres mode tmpl .env",
        "cp --backup tmpl .env",
    ] {
        assert_eq!(writes(line), [".env"], "{line}");
    }
    // A link made with an option cut short is one.
    assert!(lex("cp --symb a b && cat b").opaque.contains(&Opaque::NewLink));
    assert!(writes("install --direc a b").is_empty());
}
