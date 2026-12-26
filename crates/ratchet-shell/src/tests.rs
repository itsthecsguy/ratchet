use super::*;

fn texts(s: &str) -> Vec<String> {
    parse(s).into_iter().map(|c| c.text).collect()
}

fn programs(s: &str) -> Vec<String> {
    parse(s).into_iter().map(|c| c.program).collect()
}

fn find<'a>(cmds: &'a [SimpleCommand], program: &str) -> &'a SimpleCommand {
    cmds.iter().find(|c| c.program == program).unwrap_or_else(|| panic!("no {program} in {cmds:?}"))
}

#[test]
fn simple_command() {
    let cmds = parse("npm i zod");
    assert_eq!(cmds.len(), 1);
    let c = &cmds[0];
    assert_eq!(c.program, "npm");
    assert_eq!(c.program_raw, "npm");
    assert_eq!(c.args, ["i", "zod"]);
    assert_eq!(c.text, "npm i zod");
    assert_eq!(c.depth, 0);
    assert!(!c.piped && !c.status_masked);
    assert_eq!(c.operator_after, None);
    assert!(!lex("npm i zod").is_opaque());
}

#[test]
fn empty_and_blank() {
    assert!(parse("").is_empty());
    assert!(parse("   \n\t ").is_empty());
    assert!(parse("# just a comment").is_empty());
    assert!(parse(";;; && ||").is_empty());
}

#[test]
fn compound_operators() {
    let cmds = parse("cd services/api && npx tsc || echo failed; ls | wc -l & true");
    let p: Vec<&str> = cmds.iter().map(|c| c.program.as_str()).collect();
    assert_eq!(p, ["cd", "npx", "echo", "ls", "wc", "true"]);
    let ops: Vec<Option<Operator>> = cmds.iter().map(|c| c.operator_after).collect();
    assert_eq!(
        ops,
        [
            Some(Operator::And),
            Some(Operator::Or),
            Some(Operator::Seq),
            Some(Operator::Pipe),
            Some(Operator::Background),
            None
        ]
    );
}

#[test]
fn newlines_and_continuations() {
    assert_eq!(texts("echo a\nnpm ci\n"), ["echo a", "npm ci"]);
    assert_eq!(texts("npm \\\n  install \\\n  lodash"), ["npm install lodash"]);
    assert_eq!(texts("echo a |& cat"), ["echo a", "cat"]);
}

#[test]
fn quotes_and_escapes() {
    assert_eq!(parse("echo 'a b' \"c d\" e\\ f")[0].args, ["a b", "c d", "e f"]);
    assert_eq!(texts("echo npm is not used"), ["echo npm is not used"]);
    assert_eq!(texts("echo 'npm i && yarn'"), ["echo npm i && yarn"]);
    assert_eq!(texts("echo \"a; npm i\""), ["echo a; npm i"]);
    assert_eq!(parse("echo \"a \\\"q\\\" \\$x\"")[0].args, ["a \"q\" $x"]);
    assert_eq!(parse("echo $'a\\tb\\x41'")[0].args, ["a\tbA"]);
    assert_eq!(parse("echo ''")[0].args, [""]);
}

#[test]
fn quoted_program_words_are_unquoted() {
    assert_eq!(programs("'npm' i"), ["npm"]);
    assert_eq!(programs("n\"\"pm i"), ["npm"]);
    assert_eq!(programs("\\npm i"), ["npm"]);
    assert_eq!(programs("n\\pm i"), ["npm"]);
}

#[test]
fn basename_of_program() {
    let c = &parse("/usr/local/bin/npm ci")[0];
    assert_eq!(c.program, "npm");
    assert_eq!(c.program_raw, "/usr/local/bin/npm");
    assert_eq!(c.text, "npm ci");
    assert_eq!(programs("./node_modules/.bin/yarn add x"), ["yarn"]);
    assert_eq!(basename("/usr/bin/npm"), "npm");
    assert_eq!(basename("npm"), "npm");
    assert_eq!(basename("dir/"), "");
}

#[test]
fn env_prefixes() {
    let c = &parse("HUSKY=0 CI=\"a b\" git commit -m msg")[0];
    assert_eq!(c.program, "git");
    assert_eq!(c.env, [("HUSKY".to_owned(), "0".to_owned()), ("CI".to_owned(), "a b".to_owned())]);
    assert_eq!(c.args, ["commit", "-m", "msg"]);
    assert_eq!(c.text, "git commit -m msg");
    // An assignment after the program word is an argument.
    assert_eq!(parse("make CC=gcc")[0].args, ["CC=gcc"]);
    // Assignment only: no command.
    assert!(parse("FOO=bar").is_empty());
    // A quoted name is not an assignment.
    assert_eq!(programs("'A'=b c"), ["A=b"]);
    assert_eq!(parse("A+=x cmd")[0].env, [("A".to_owned(), "x".to_owned())]);
    assert_eq!(programs("arr=(1 2 3) cmd"), ["cmd"]);
}

#[test]
fn redirections_are_dropped() {
    assert_eq!(texts("npm test > out.log 2>&1"), ["npm test"]);
    assert_eq!(texts("npm test 2>/dev/null >>log"), ["npm test"]);
    assert_eq!(texts("npm test &> all.log"), ["npm test"]);
    assert_eq!(texts("cat < in.txt"), ["cat"]);
    assert_eq!(texts(">out npm test"), ["npm test"]);
    assert_eq!(texts("echo 2 > f"), ["echo 2"]);
    assert_eq!(texts("npm test 2>&1 | tee log"), ["npm test", "tee log"]);
}

#[test]
fn sh_c_recursion() {
    let cmds = parse("sh -c 'yarn test'");
    assert_eq!(cmds.len(), 2);
    assert_eq!(cmds[0].program, "sh");
    assert_eq!(cmds[0].depth, 0);
    assert_eq!(cmds[1].text, "yarn test");
    assert_eq!(cmds[1].depth, 1);

    assert_eq!(programs("bash -lc \"cd x && npx tsc\""), ["bash", "cd", "npx"]);
    assert_eq!(programs("/bin/bash -e -o pipefail -c 'npm ci' name"), ["bash", "npm"]);
    assert_eq!(programs("zsh -c 'npm i'; dash -c 'yarn'"), ["zsh", "npm", "dash", "yarn"]);
    // A script file is not a script string.
    assert_eq!(programs("bash build.sh npm"), ["bash"]);
    assert_eq!(programs("bash -x build.sh"), ["bash"]);
}

#[test]
fn nested_sh_c() {
    let cmds = parse("sh -c \"bash -c 'npx tsc'\"");
    let p: Vec<(&str, u8)> = cmds.iter().map(|c| (c.program.as_str(), c.depth)).collect();
    assert_eq!(p, [("sh", 0), ("bash", 1), ("npx", 2)]);
}

#[test]
fn sh_c_order_is_wrapper_then_script_then_rest() {
    assert_eq!(programs("echo a && sh -c 'npm i; yarn' && echo b"), ["echo", "sh", "npm", "yarn", "echo"]);
}

#[test]
fn launchers() {
    assert_eq!(programs("sudo npm i"), ["sudo", "npm"]);
    assert_eq!(programs("sudo -u root -E npm i"), ["sudo", "npm"]);
    assert_eq!(programs("env npm i"), ["env", "npm"]);
    assert_eq!(programs("env -i -u HOME npm i"), ["env", "npm"]);
    assert_eq!(programs("nohup npm start &"), ["nohup", "npm"]);
    assert_eq!(programs("time -p npm test"), ["time", "npm"]);
    assert_eq!(programs("command npm i"), ["command", "npm"]);
    assert_eq!(programs("exec -a x npm i"), ["exec", "npm"]);
    assert_eq!(programs("nice -n 10 npm i"), ["nice", "npm"]);
    assert_eq!(programs("nice -n10 npm i"), ["nice", "npm"]);
    assert_eq!(programs("timeout 30 npm test"), ["timeout", "npm"]);
    assert_eq!(programs("timeout -s KILL --kill-after=5 30s npm test"), ["timeout", "npm"]);
    assert_eq!(programs("echo x | xargs -n 1 -I{} npm i {}"), ["echo", "xargs", "npm"]);
    assert_eq!(programs("stdbuf -oL npm test"), ["stdbuf", "npm"]);
    assert_eq!(programs("sudo -- npm i"), ["sudo", "npm"]);
    // Launcher chains and a shell at the end.
    assert_eq!(programs("sudo env nice npm i"), ["sudo", "env", "nice", "npm"]);
    assert_eq!(programs("sudo sh -c 'npm i'"), ["sudo", "sh", "npm"]);
    assert_eq!(programs("timeout 5 env bash -c 'yarn'"), ["timeout", "env", "bash", "yarn"]);
    // Lookups do not run the program.
    assert_eq!(programs("command -v npm"), ["command"]);
    // A launcher with nothing to launch.
    assert_eq!(programs("env"), ["env"]);
    assert_eq!(programs("timeout 5"), ["timeout"]);
}

#[test]
fn launcher_text_and_env() {
    let cmds = parse("env HUSKY=0 FOO=1 git commit");
    assert_eq!(cmds[0].text, "env HUSKY=0 FOO=1 git commit");
    assert_eq!(cmds[1].text, "git commit");
    assert_eq!(cmds[1].env, [("HUSKY".to_owned(), "0".to_owned()), ("FOO".to_owned(), "1".to_owned())]);
    assert_eq!(cmds[1].depth, 0);
    let cmds = parse("sudo /usr/bin/npm ci");
    assert_eq!(cmds[1].program, "npm");
    assert_eq!(cmds[1].program_raw, "/usr/bin/npm");
}

#[test]
fn env_split_string_and_eval() {
    assert_eq!(programs("env -S 'npm i' x"), ["env", "npm"]);
    assert_eq!(programs("eval 'npm i && yarn'"), ["eval", "npm", "yarn"]);
    assert_eq!(parse("eval npm i")[1].depth, 1);
}

#[test]
fn find_exec() {
    assert_eq!(programs("find . -name '*.js' -exec npm i {} \\;"), ["find", "npm"]);
    assert_eq!(programs("find . -exec sh -c 'yarn' \\; -execdir npx tsc +"), ["find", "sh", "npx", "yarn"]);
}

#[test]
fn substitutions() {
    let cmds = parse("echo $(npm root -g)/x `yarn bin`");
    let p: Vec<(&str, u8, bool)> = cmds.iter().map(|c| (c.program.as_str(), c.depth, c.status_masked)).collect();
    assert_eq!(p, [("echo", 0, false), ("npm", 1, true), ("yarn", 1, true)]);
    assert_eq!(programs("X=$(npm ci) echo \"v: $(yarn -v)\""), ["echo", "npm", "yarn"]);
    assert_eq!(programs("echo $(echo $(npx x))"), ["echo", "echo", "npx"]);
    assert_eq!(programs("diff <(npm ls) <(yarn list)"), ["diff", "npm", "yarn"]);
    assert_eq!(programs("echo ${X:-$(npm ci)}").last().map(String::as_str), Some("npm"));
    // A closing parenthesis inside quotes does not end the substitution.
    assert_eq!(programs("echo $(echo ')' && npm i)"), ["echo", "echo", "npm"]);
    // Single quotes keep it literal.
    assert_eq!(programs("echo '$(npm i)'"), ["echo"]);
    // Arithmetic expansion `$((...))` does not emit fake commands.
    assert_eq!(programs("echo $((1 + 2))"), ["echo"]);
    assert_eq!(programs("echo $(( (1 + 2) * 3 ))"), ["echo"]);
    assert_eq!(programs("echo $(( $(npm root) + 1 ))").into_iter().filter(|p| p == "npm").count(), 1);
}

#[test]
fn bare_env_assignments_carry_forward_in_scope() {
    let cmds = parse("HUSKY=0; export HUSKY; git commit -m wip");
    assert_eq!(cmds.len(), 2);
    assert_eq!(cmds[0].program, "export");
    assert_eq!(cmds[0].env, [("HUSKY".to_owned(), "0".to_owned())]);
    assert_eq!(cmds[1].program, "git");
    assert_eq!(cmds[1].env, [("HUSKY".to_owned(), "0".to_owned())]);

    // Later assignment overwrites; `unset` removes; subshell does not leak out.
    let cmds = parse("HUSKY=0; HUSKY=1; git commit");
    assert_eq!(find(&cmds, "git").env, [("HUSKY".to_owned(), "1".to_owned())]);
    let cmds = parse("HUSKY=0; unset HUSKY; git commit");
    assert!(find(&cmds, "git").env.is_empty());
    let cmds = parse("(HUSKY=0; echo hi); git commit");
    assert_eq!(find(&cmds, "echo").env, [("HUSKY".to_owned(), "0".to_owned())]);
    assert!(find(&cmds, "git").env.is_empty());
    let cmds = parse("HUSKY=0; (git commit)");
    assert_eq!(find(&cmds, "git").env, [("HUSKY".to_owned(), "0".to_owned())]);
}

#[test]
fn shell_script_propagates_pipefail() {
    assert!(!find(&parse("bash -o pipefail -c 'pnpm test | tail -20'"), "pnpm").status_masked);
    assert!(!find(&parse("bash -euo pipefail -c 'pnpm test | tail -20'"), "pnpm").status_masked);
    assert!(find(&parse("bash -o pipefail +o pipefail -c 'pnpm test | tail -20'"), "pnpm").status_masked);
    assert!(!find(&parse("bash -o pipefail <<EOF\npnpm test | tail -20\nEOF"), "pnpm").status_masked);
}

#[test]
fn groups() {
    let cmds = parse("(cd a && npm i) && { yarn; npx x; }");
    let p: Vec<(&str, u8)> = cmds.iter().map(|c| (c.program.as_str(), c.depth)).collect();
    assert_eq!(p, [("cd", 1), ("npm", 1), ("yarn", 0), ("npx", 0)]);
    assert!(!lex("(cd a && npm i) && { yarn; npx x; }").is_opaque());
}

#[test]
fn keywords() {
    assert_eq!(programs("if npm ci; then yarn; else npx x; fi"), ["npm", "yarn", "npx"]);
    assert_eq!(programs("for f in a b; do npm i $f; done"), ["npm"]);
    assert_eq!(programs("while true; do npm test; done"), ["true", "npm"]);
    assert_eq!(programs("! npm test"), ["npm"]);
    assert_eq!(programs("[[ -f a && -f b ]] && npm i"), ["[[", "npm"]);
    // Quoted keywords are ordinary words.
    assert_eq!(programs("'if' x"), ["if"]);
    assert_eq!(texts("echo if then fi"), ["echo if then fi"]);
}

#[test]
fn case_and_functions_are_skimmed_and_flagged() {
    let l = lex("case $x in a) npm i ;; esac");
    assert!(l.opaque.contains(&Opaque::Syntax));
    assert!(l.commands.iter().any(|c| c.program == "npm"));
    let l = lex("f() { npm i; }; f");
    assert!(l.opaque.contains(&Opaque::Syntax));
    assert!(l.commands.iter().any(|c| c.text == "npm i"));
    let l = lex("function g { yarn; }");
    assert!(l.commands.iter().any(|c| c.program == "yarn"));
}

#[test]
fn heredocs() {
    // The body of a here-document is data, not commands.
    assert_eq!(programs("cat <<EOF > notes.txt\nnpm install\nyarn add x\nEOF\necho done"), ["cat", "echo"]);
    assert_eq!(programs("cat <<'EOF' | wc -l\nnpm i\nEOF"), ["cat", "wc"]);
    assert_eq!(programs("cat <<-EOF\n\tnpm i\n\tEOF\nls"), ["cat", "ls"]);
    // Fed to a shell, it is a script.
    assert_eq!(programs("bash <<EOF\nnpm install\nEOF"), ["bash", "npm"]);
    assert_eq!(programs("sh -s <<'X'\nyarn\nX\necho ok"), ["sh", "yarn", "echo"]);
    assert_eq!(programs("bash <<< 'npx tsc'"), ["bash", "npx"]);
    assert_eq!(programs("cat <<< 'npx tsc'"), ["cat"]);
    assert!(lex("cat <<EOF\nnpm i").opaque.contains(&Opaque::Unterminated));
}

#[test]
fn comments() {
    assert_eq!(texts("echo a # npm i\nls"), ["echo a", "ls"]);
    assert_eq!(texts("echo a#b"), ["echo a#b"]);
    assert_eq!(texts("# npm i\nyarn"), ["yarn"]);
}

#[test]
fn piped_flag() {
    let cmds = parse("pnpm test | tee log");
    assert!(cmds[0].piped && cmds[0].status_masked);
    assert!(cmds[1].piped && !cmds[1].status_masked);
    let cmds = parse("pnpm test && echo ok");
    assert!(!cmds[0].piped && !cmds[1].piped);
    // Commands inside a piped shell script are piped too.
    let cmds = parse("sh -c 'pnpm test' | tail");
    assert!(find(&cmds, "pnpm").piped);
    assert!(find(&cmds, "pnpm").status_masked);
    let cmds = parse("(pnpm test; ls) | cat");
    assert!(cmds.iter().all(|c| c.piped));
    let cmds = parse("a | b && pnpm test");
    assert!(!find(&cmds, "pnpm").piped);
}

#[test]
fn status_masking() {
    let masked = |s: &str| find(&parse(s), "pnpm").status_masked;
    assert!(!masked("pnpm test"));
    assert!(!masked("pnpm test;"));
    assert!(!masked("pnpm test\n"));
    assert!(!masked("pnpm test # ; true"));
    assert!(!masked("cd x && pnpm test"));
    assert!(!masked("pnpm test && echo ok"));
    assert!(!masked("cd x; pnpm test"));
    assert!(!masked("FOO=1 pnpm test 2>&1"));
    assert!(!masked("timeout 60 pnpm test"));
    assert!(!masked("sh -c 'pnpm test'"));
    assert!(!masked("(cd x && pnpm test)"));
    assert!(!masked("{ pnpm test; }"));
    assert!(!masked("if true; then pnpm test; fi"));

    assert!(masked("pnpm test || true"));
    assert!(masked("pnpm test; true"));
    assert!(masked("pnpm test\ntrue"));
    assert!(masked("pnpm test &"));
    assert!(masked("pnpm test & wait"));
    assert!(masked("! pnpm test"));
    assert!(masked("pnpm test | cat"));
    assert!(masked("pnpm test && lint || true"));
    assert!(masked("echo $(pnpm test)"));
    assert!(masked("echo `pnpm test`"));
    assert!(masked("sh -c 'pnpm test' || true"));
    assert!(masked("sh -c 'pnpm test; true'"));
    assert!(masked("sh -c 'pnpm test'; echo $?"));
    assert!(masked("(pnpm test) || true"));
    assert!(masked("(pnpm test; true)"));
    assert!(masked("{ pnpm test; } ; echo done"));
    assert!(masked("timeout 60 pnpm test || echo failed"));
    assert!(masked("if pnpm test; then echo ok; fi"));

    // Only the masked side is masked.
    let cmds = parse("a || pnpm test");
    assert!(cmds[0].status_masked && !cmds[1].status_masked);
    let cmds = parse("a; b; pnpm test");
    assert!(cmds[0].status_masked && cmds[1].status_masked && !cmds[2].status_masked);
}

#[test]
fn opaque_dynamic_program() {
    assert!(lex("$CMD install").opaque.contains(&Opaque::DynamicProgram));
    assert!(lex("$(which npm) install").opaque.contains(&Opaque::DynamicProgram));
    assert!(lex("`which npm` install").opaque.contains(&Opaque::DynamicProgram));
    assert!(lex("\"$NPM\" install").opaque.contains(&Opaque::DynamicProgram));
    assert!(lex("sh -c \"$SCRIPT\"").opaque.contains(&Opaque::DynamicProgram));
    assert!(lex("n$X i").opaque.contains(&Opaque::DynamicProgram));
    // The basename is literal: not opaque.
    let l = lex("$HOME/bin/npm ci");
    assert!(!l.is_opaque());
    assert_eq!(l.commands[0].program, "npm");
    // Dynamic arguments are fine.
    assert!(!lex("npm i $PKG \"${OTHER}\"").is_opaque());
}

#[test]
fn opaque_stdin_script_and_unterminated() {
    assert!(lex("curl -s https://x | sh").opaque.contains(&Opaque::StdinScript));
    assert!(lex("echo 'npm i' | bash -s").opaque.contains(&Opaque::StdinScript));
    assert!(!lex("bash").is_opaque());
    assert!(lex("echo 'abc").opaque.contains(&Opaque::Unterminated));
    assert!(lex("echo \"abc").opaque.contains(&Opaque::Unterminated));
    assert!(lex("echo $(npm i").opaque.contains(&Opaque::Unterminated));
    assert!(lex("(npm i").opaque.contains(&Opaque::Unterminated));
    assert!(lex("npm i)").opaque.contains(&Opaque::Syntax));
    // Unterminated quotes are closed at end of input.
    assert_eq!(texts("sh -c 'npm i"), ["sh -c npm i", "npm i"]);
    assert_eq!(programs("echo $(npm i"), ["echo", "npm"]);
}

#[test]
fn size_cap() {
    let big = "a".repeat(MAX_COMMAND_BYTES + 1);
    let l = lex(&big);
    assert!(l.commands.is_empty());
    assert!(l.opaque.contains(&Opaque::TooLong));
    let ok = format!("echo {}", "a".repeat(MAX_COMMAND_BYTES - 5));
    assert_eq!(parse(&ok).len(), 1);
}

#[test]
fn depth_cap() {
    // Build sh -c nesting deeper than MAX_DEPTH with eval, which needs no
    // quoting: eval eval eval ... npm i
    let mut s = String::new();
    for _ in 0..(MAX_DEPTH as usize + 3) {
        s.push_str("eval ");
    }
    s.push_str("npm i");
    let l = lex(&s);
    assert!(l.opaque.contains(&Opaque::TooDeep));
    assert!(l.commands.iter().all(|c| c.depth <= MAX_DEPTH));
    assert!(l.commands.len() <= MAX_DEPTH as usize + 1);
}

#[test]
fn deep_nesting_does_not_overflow() {
    let n = 20_000;
    let parens = format!("{}npm i{}", "(".repeat(n), ")".repeat(n));
    let l = lex(&parens);
    assert_eq!(l.commands.len(), 1);
    assert_eq!(l.commands[0].depth, u8::MAX);

    let subs = format!("echo {}npm i{}", "$(".repeat(n), ")".repeat(n));
    let l = lex(&subs);
    assert!(l.opaque.contains(&Opaque::TooDeep));
    assert!(l.commands.len() <= MAX_DEPTH as usize + 1);

    let braces = format!("{}x{}", "${".repeat(n), "}".repeat(n));
    let _ = lex(&braces);
    let ticks = "`".repeat(n);
    let _ = lex(&ticks);
    let quotes = "\"$(".repeat(n);
    let _ = lex(&quotes);
}

#[test]
fn launcher_chain_cap() {
    let s = "env ".repeat(10_000) + "npm i";
    let l = lex(&s);
    assert!(l.opaque.contains(&Opaque::TooDeep));
    assert_eq!(l.commands.len(), MAX_UNWRAP);
}

/// 64 assignments of 850 bytes, then `mid`, then `tail` short commands.
fn padded(mid: &str, tail: usize) -> String {
    let mut s = String::new();
    for i in 0..64 {
        s.push_str(&format!("A{i}={}; ", "x".repeat(850)));
    }
    s.push_str(mid);
    s.push(';');
    s.push_str(&"a;".repeat(tail));
    s
}

#[test]
fn carried_assignments_are_copied_within_a_budget() {
    // Every command carries the assignments made before it. With 55 KB of
    // them and thousands of commands that was 200 MB of copying; now the
    // line has an allowance, and the command in the middle is still listed.
    let line = padded("npm install", 4000);
    assert!(line.len() < MAX_COMMAND_BYTES);
    let l = lex(&line);
    assert!(l.commands.iter().any(|c| c.program == "npm" && c.args == ["install"]), "the command is listed");
    assert!(l.opaque.contains(&Opaque::CarryLimit));
    let copied: usize =
        l.commands.iter().flat_map(|c| &c.env).map(|(k, v)| k.len() + v.len() + CARRY_ENTRY_COST).sum();
    assert!(copied <= CARRY_BUDGET, "{copied} carried over {} commands", l.commands.len());
    // The commands lexed before the allowance ran out carry everything.
    let npm = l.commands.iter().find(|c| c.program == "npm").unwrap();
    assert_eq!(npm.env.len(), 64);
    // Once it has run out, a command is listed without them.
    assert!(l.commands.last().unwrap().env.is_empty());

    // A nested script and a wrapped command each take a copy: both count.
    for tail in ["echo $(a);", "env B=1 a;"] {
        let line = padded("true", 0) + &tail.repeat(600);
        assert!(line.len() < MAX_COMMAND_BYTES);
        assert!(lex(&line).opaque.contains(&Opaque::CarryLimit), "{tail}");
    }

    // An ordinary line is nowhere near it.
    let l = lex("HUSKY=0; export CI=1; git commit -m x && git push");
    assert!(l.opaque.is_empty(), "{:?}", l.opaque);
    let push = l.commands.last().unwrap();
    assert_eq!(push.env, [("HUSKY".to_owned(), "0".to_owned()), ("CI".to_owned(), "1".to_owned())]);
    let l = lex(&("A=1; B=2; C=3; ".to_owned() + &"make test;".repeat(500)));
    assert!(l.opaque.is_empty(), "{:?}", l.opaque);
    assert!(l.commands.iter().filter(|c| c.program == "make").all(|c| c.env.len() == 3));
}

#[test]
fn an_assignment_past_the_carried_limit_makes_the_line_opaque() {
    let many = |n: usize| (0..n).map(|i| format!("A{i}=1; ")).collect::<String>() + "HUSKY=0; git commit";
    // 63 and one more fit, and the last one reaches the command.
    let l = lex(&many(MAX_SHELL_ENV - 1));
    assert!(l.opaque.is_empty(), "{:?}", l.opaque);
    assert!(l.commands.last().unwrap().env.iter().any(|(k, v)| k == "HUSKY" && v == "0"));
    // One past the limit is not carried: say so instead of dropping it.
    let l = lex(&many(MAX_SHELL_ENV));
    assert!(!l.commands.last().unwrap().env.iter().any(|(k, _)| k == "HUSKY"));
    assert!(l.opaque.contains(&Opaque::CarryLimit));
    // The same for assignments in front of one command.
    let prefix = (0..=MAX_SHELL_ENV).map(|i| format!("A{i}=1 ")).collect::<String>();
    let l = lex(&format!("B=1; {prefix}git commit"));
    assert!(l.opaque.contains(&Opaque::CarryLimit));
}

#[test]
fn command_count_cap() {
    let s = "a;".repeat(MAX_COMMANDS + 50);
    let l = lex(&s);
    assert_eq!(l.commands.len(), MAX_COMMANDS);
    assert!(l.opaque.contains(&Opaque::TooMany));
    assert!(l.commands.iter().all(|c| c.status_masked));
}

#[test]
fn never_panics_on_junk() {
    let seeds = [
        "", "\\", "'", "\"", "`", "$", "$(", "${", "$((", "<(", "<<", "<<<", "<<-", "&>", ">&", "|&", ";;", "(", ")",
        "{", "}", "!", "#", "=", "+=", "a=(", "$'\\x", "$'\\", "\n", "é", "日本語 'ü", "sh -c", "env -S", "find -exec",
        "eval", "xargs", "timeout", "[[", "]]", "case", "for", "function", "2>", "<<EOF\n", "\\\n", "\u{0}", "a\u{0}b",
        "npm.cmd", "cmd /c", "powershell -Command", "env -", "C:\\tools\\npm.exe",
    ];
    // Every pair of seeds, with and without a space: a cheap deterministic fuzz.
    for a in seeds {
        for b in seeds {
            for sep in ["", " "] {
                let s = format!("{a}{sep}{b}");
                let l = lex(&s);
                for c in &l.commands {
                    assert_eq!(c.program, normalize_program(&c.program_raw));
                    assert!(c.text.starts_with(&c.program));
                }
                let _ = split_words(&s);
            }
        }
    }
    // Every prefix of a busy command line (also cuts multi-byte characters
    // only at boundaries).
    let busy = "A=1 sudo -u x sh -c \"echo $(npm i 'é' | cat) && `yarn`\" <<EOF 2>&1 || { (true); }\nbody ü\nEOF\nfor i in 1; do $X; done # c";
    for (i, _) in busy.char_indices() {
        let _ = lex(&busy[..i]);
    }
}

#[test]
fn deterministic() {
    let s = "cd a && sudo sh -c 'npm i | cat' ; echo $(yarn) || true";
    assert_eq!(lex(s), lex(s));
}

#[test]
fn unicode_is_preserved() {
    assert_eq!(parse("echo 'héllo wörld' 日本")[0].args, ["héllo wörld", "日本"]);
    assert_eq!(parse("echo \\é")[0].args, ["é"]);
}

#[test]
fn split_words_basic() {
    assert_eq!(split_words("pnpm test"), ["pnpm", "test"]);
    assert_eq!(split_words("  cargo   test  --all "), ["cargo", "test", "--all"]);
    assert_eq!(split_words("sh -c 'a b' \"c d\" e\\ f"), ["sh", "-c", "a b", "c d", "e f"]);
    assert_eq!(split_words("a && b | c"), ["a", "&&", "b", "|", "c"]);
    assert_eq!(split_words("''"), [""]);
    assert!(split_words("").is_empty());
    assert_eq!(split_words("'unterminated x"), ["unterminated x"]);
}

/// Review finding: `set -o pipefail; pnpm test | tail -5` and
/// `pnpm test || exit 1` keep the test's exit status.
#[test]
fn pipefail_and_exit_on_failure_keep_the_status() {
    for line in [
        "set -o pipefail; pnpm test | tail -5",
        "set -o pipefail && pnpm test 2>&1 | tail -20",
        "set -euo pipefail\npnpm test | tee out.log",
        "pnpm test || exit 1",
        "pnpm test || exit",
        "pnpm test || return 2",
        "cd app && pnpm test || exit 1",
        "yes | pnpm test",
    ] {
        let cmds = parse(line);
        assert!(!find(&cmds, "pnpm").status_masked, "{line}");
        assert!(!find(&cmds, "pnpm").conditional, "{line}");
    }
    for line in [
        "pnpm test | tail -5",
        "pnpm test 2>&1 | tee out.log",
        "set +o pipefail; pnpm test | tail",
        "set -o pipefail; set +o pipefail; pnpm test | tail",
        "(set -o pipefail); pnpm test | tail",
        "true || set -o pipefail; pnpm test | tail",
        "pnpm test || exit 0",
        "pnpm test || true",
        "pnpm test || echo failed",
        "pnpm test || { echo failed; exit 1; }",
        "pnpm test ||",
    ] {
        let cmds = parse(line);
        assert!(find(&cmds, "pnpm").status_masked, "{line}");
    }
    // The pipeline members are still marked as piped.
    assert!(find(&parse("set -o pipefail; pnpm test | tail"), "pnpm").piped);
    // A subshell inherits pipefail; a nested shell does not.
    assert!(!find(&parse("set -o pipefail; (pnpm test | tail)"), "pnpm").status_masked);
    assert!(find(&parse("set -o pipefail; sh -c 'pnpm test | tail'"), "pnpm").status_masked);
    assert!(!find(&parse("sh -c 'set -o pipefail; pnpm test | tail'"), "pnpm").status_masked);
}

/// Review finding: a test command that may never have executed is not
/// evidence.
#[test]
fn conditional_commands_are_flagged() {
    for line in [
        "true || pnpm test",
        "true || { pnpm test; }",
        "true || (cd app && pnpm test)",
        "true || sh -c 'pnpm test'",
        "if false; then pnpm test; fi",
        "if pnpm test; then echo ok; fi",
        "while false; do pnpm test; done",
        "for f in $FILES; do pnpm test; done",
        "f() { pnpm test; }",
        "function f { pnpm test; }",
        "xargs pnpm test < files",
        "watch pnpm test",
        "find . -name x -exec pnpm test ;",
        "case $x in a) pnpm test;; esac",
    ] {
        let cmds = parse(line);
        assert!(find(&cmds, "pnpm").conditional, "{line}");
    }
    for line in [
        "pnpm test",
        "cd app && pnpm test",
        "true && pnpm test",
        "false || true && pnpm test",
        "true || echo x; pnpm test",
        "if true; then echo x; fi; pnpm test",
        "for f in a b; do echo $f; done && pnpm test",
        "{ pnpm test; }",
        "(cd app && pnpm test)",
        "time pnpm test",
        "timeout 600 pnpm test",
        "env CI=1 pnpm test",
        "sh -c 'pnpm test'",
        "f() { echo x; }; pnpm test",
    ] {
        let cmds = parse(line);
        assert!(!find(&cmds, "pnpm").conditional, "{line}");
    }
}

#[test]
fn write_targets_from_redirections_and_mutating_commands() {
    // Output redirections
    assert_eq!(parse("echo hi > .env")[0].write_targets, [".env"]);
    assert_eq!(parse("echo hi >> secrets.txt")[0].write_targets, ["secrets.txt"]);
    assert_eq!(parse("echo hi >| out.txt")[0].write_targets, ["out.txt"]);
    assert_eq!(parse("cmd &> all.log")[0].write_targets, ["all.log"]);
    assert_eq!(parse("cmd &>> all.log")[0].write_targets, ["all.log"]);
    assert_eq!(parse("cmd 1> stdout.log 2> stderr.log")[0].write_targets, ["stdout.log", "stderr.log"]);
    assert_eq!(parse("> .env")[0].write_targets, [".env"]);
    assert_eq!(parse("sh -c 'echo x > .env'")[1].write_targets, [".env"]);

    // Ignored targets: /dev/null, fd duplications, input redirections
    assert!(parse("cmd > /dev/null 2>&1")[0].write_targets.is_empty());
    assert!(parse("cmd 2>/dev/null >&2")[0].write_targets.is_empty());
    assert!(parse("cat < .env")[0].write_targets.is_empty());

    // Known file-mutating commands
    assert_eq!(find(&parse("echo x | tee -a .env other.txt"), "tee").write_targets, [".env", "other.txt"]);
    assert!(find(&parse("echo x | tee /dev/null -"), "tee").write_targets.is_empty());
    assert_eq!(parse("sed -i 's/a/b/' .env")[0].write_targets, [".env"]);
    assert_eq!(parse("sed -i.bak 's/a/b/' a.txt b.txt")[0].write_targets, ["a.txt", "b.txt"]);
    assert_eq!(parse("sed -i '' 's/a/b/' .env")[0].write_targets, [".env"]);
    assert_eq!(parse("sed -i -e 's/a/b/' .env")[0].write_targets, [".env"]);
    assert_eq!(parse("sed --in-place 's/a/b/' .env")[0].write_targets, [".env"]);
    assert!(parse("sed 's/a/b/' .env")[0].write_targets.is_empty());
    assert_eq!(parse("cp -f src.txt .env")[0].write_targets, [".env"]);
    assert_eq!(parse("mv tmp.txt secrets/prod.env")[0].write_targets, ["tmp.txt", "secrets/prod.env"]);
    assert_eq!(parse("mv .env backup.txt")[0].write_targets, [".env", "backup.txt"]);
    assert_eq!(parse("mv -t backup .env")[0].write_targets, [".env", "backup/.env"]);
    assert_eq!(parse("cp prod.json secrets/")[0].write_targets, ["secrets/prod.json", "secrets/"]);
    assert_eq!(
        parse("cp a.json prod.json secrets")[0].write_targets,
        ["secrets/a.json", "secrets/prod.json", "secrets"]
    );
    assert_eq!(parse("cp -t secrets a.env b.env")[0].write_targets, ["secrets/a.env", "secrets/b.env"]);
    assert_eq!(parse("touch -t 202501010000 .env a.txt")[0].write_targets, [".env", "a.txt"]);
    assert_eq!(parse("truncate -s 0 .env")[0].write_targets, [".env"]);
    assert_eq!(parse("rm -rf .env lock.yaml")[0].write_targets, [".env", "lock.yaml"]);
    assert_eq!(parse("unlink .env")[0].write_targets, [".env"]);
    assert_eq!(parse("dd if=/dev/zero of=.env bs=1 count=1")[0].write_targets, [".env"]);
    assert!(parse("dd if=a of=/dev/null")[0].write_targets.is_empty());

    // Wrapped mutating command attaches targets to the inner command.
    let wrapped = parse("sudo tee .env");
    assert!(wrapped[0].write_targets.is_empty());
    assert_eq!(wrapped[1].write_targets, [".env"]);
}

#[test]
fn input_redirects_are_recorded_as_files_the_command_reads() {
    let files = |line: &str| -> Vec<Vec<String>> { lex(line).commands.into_iter().map(|c| c.input_files).collect() };
    assert_eq!(files("grep KEY < .env"), [vec![".env".to_owned()]]);
    assert_eq!(files("sort <.env >out.txt"), [vec![".env".to_owned()]]);
    assert_eq!(files("wc -l < a < b"), [vec!["a".to_owned(), "b".to_owned()]]);
    // Not files: a duplicated descriptor, a here-document, a here-string,
    // process substitution, and the null device.
    for line in ["cat <&3", "cat <<EOF\nx\nEOF", "cat <<< text", "diff <(ls a) <(ls b)", "cmd < /dev/null"] {
        assert!(files(line).iter().all(Vec::is_empty), "{line}: {:?}", files(line));
    }
    // An output redirect stays a write target only.
    let l = lex("echo x > out.txt");
    assert!(l.commands[0].input_files.is_empty());
    assert_eq!(l.commands[0].write_targets, ["out.txt"]);
}

#[test]
fn a_redirect_after_a_group_does_not_change_how_its_commands_are_classified() {
    // `(pnpm test) < in.txt` and `(pnpm test) > out.log` used to start a
    // second pipeline member, which marked the test run as piped and
    // status-masked and so changed finish-rule evidence.
    let plain = lex("(pnpm test)").commands;
    for line in ["(pnpm test) < in.txt", "(pnpm test) > out.log", "(pnpm test) > out.log 2>&1", "(pnpm test) <> io.txt"] {
        let got = lex(line).commands;
        assert_eq!(got.len(), plain.len(), "{line}: {got:?}");
        assert_eq!((got[0].program.as_str(), got[0].piped, got[0].status_masked), ("pnpm", plain[0].piped, plain[0].status_masked), "{line}");
    }
    let looped = lex("while read p; do pnpm test \"$p\"; done < pkgs.txt").commands;
    let test_run = looped.iter().find(|c| c.program == "pnpm").unwrap();
    let bare = lex("while read p; do pnpm test \"$p\"; done").commands;
    let bare_run = bare.iter().find(|c| c.program == "pnpm").unwrap();
    assert_eq!((test_run.piped, test_run.status_masked), (bare_run.piped, bare_run.status_masked));
    // The file is still recorded, on the last command of the group.
    assert!(looped.iter().any(|c| c.input_files == ["pkgs.txt"]), "{looped:?}");
    assert!(lex("(a; b) > out.log").commands.iter().any(|c| c.program == "b" && c.write_targets == ["out.log"]));
    // `<>` opens for reading and writing.
    let rw = lex("cat <> .env").commands;
    assert_eq!((rw[0].input_files.clone(), rw[0].write_targets.clone()), (vec![".env".to_owned()], vec![".env".to_owned()]));
    // On its own, `> file` is still a write.
    assert_eq!(lex("> out.txt").commands[0].write_targets, ["out.txt"]);

    // After an operator a redirect opens a command of its own; it does not
    // reach back to the command before the operator.
    let after_and = lex("[[ -d src ]] && > src/secret.txt").commands;
    assert_eq!(after_and.last().unwrap().write_targets, ["src/secret.txt"]);
    assert!(after_and[0].write_targets.is_empty(), "{after_and:?}");
    let leading = lex("[[ -f .env ]] && < .env cat").commands;
    let cat = leading.iter().find(|c| c.program == "cat").expect("cat");
    assert_eq!(cat.input_files, [".env"]);
    let moved = lex("cd src && (cd /tmp && true) && > secret.txt echo x").commands;
    let echo = moved.iter().find(|c| c.program == "echo").expect("echo");
    assert_eq!((echo.depth, echo.write_targets.clone()), (0, vec!["secret.txt".to_owned()]));
    assert!(moved.iter().filter(|c| c.program != "echo").all(|c| c.write_targets.is_empty()), "{moved:?}");
    // And it still counts as a following command for the one before it:
    // `pnpm test; > out` and `pnpm test | > out` do not leave the test run
    // looking like the last, unmasked command.
    for line in ["pnpm test; > /tmp/out.txt", "pnpm test | > /tmp/out.txt"] {
        let got = lex(line).commands;
        assert!(got[0].status_masked, "{line}: {got:?}");
        assert_eq!(got.len(), 2, "{line}");
    }
    assert!(lex("pnpm test | > /tmp/out.txt").commands[0].piped);

    // A group whose last command is already full of targets: the group's
    // own redirect is not lost.
    let full = format!("(echo x {}) > .env", (0..80).map(|i| format!("> f{i}")).collect::<Vec<_>>().join(" "));
    assert!(lex(&full).commands.iter().any(|c| c.write_targets.iter().any(|t| t == ".env")), "{:?}", lex(&full).commands);

    // Inside `[[ ... ]]`, `<` and `>` compare; after `]]` they redirect.
    let test = lex("[[ a < .env ]] && echo hi").commands;
    assert!(test.iter().all(|c| c.input_files.is_empty() && c.write_targets.is_empty()), "{test:?}");
    let test = lex("[[ a > .env ]]").commands;
    assert!(test.iter().all(|c| c.write_targets.is_empty()), "{test:?}");
    assert_eq!(lex("[[ -f x ]] > out.txt").commands[0].write_targets, ["out.txt"]);
}

#[test]
fn env_dash_unwraps_cleanly() {
    assert_eq!(programs("env - ratchet off"), ["env", "ratchet"]);
    assert_eq!(texts("env - ratchet off"), ["env - ratchet off", "ratchet off"]);
    assert_eq!(programs("env - npm install"), ["env", "npm"]);
    assert!(!lex("env - ratchet off").is_opaque());
    let cmds = parse("env - FOO=1 -u HOME npm install");
    assert_eq!(cmds.len(), 2);
    assert_eq!(cmds[1].program, "npm");
    assert_eq!(cmds[1].env, [("FOO".to_owned(), "1".to_owned())]);
    // Bare `env -` with no command after does not panic or emit a bogus `-` command.
    assert_eq!(programs("env -"), ["env"]);
    // After `--`, `-` is the command, not an option.
    assert_eq!(programs("env -- -"), ["env", "-"]);
}

#[test]
fn cp_mv_dir_targets_and_pairs() {
    // Explicit directory targets (`.`, `..`, trailing `/` or `\`) expand directly.
    assert_eq!(parse("cp /tmp/.env .")[0].write_targets, [".env", "."]);
    assert_eq!(parse("mv /tmp/.env .")[0].write_targets, ["/tmp/.env", ".env", "."]);
    assert_eq!(parse("cp /tmp/.env ..")[0].write_targets, ["../.env", ".."]);
    assert_eq!(parse("cp /tmp/.env ./")[0].write_targets, [".env", "./"]);
    assert_eq!(parse("cp /tmp/.env sub/.")[0].write_targets, ["sub/./.env", "sub/."]);
    assert_eq!(parse("cp /tmp/.env /")[0].write_targets, ["/.env", "/"]);

    // Ambiguous single-source destination emits `(dest, src)` via `copy_move_pairs`.
    let mut cmds = parse("cp foo.txt secrets");
    assert_eq!(cmds[0].write_targets, ["secrets"]);
    assert_eq!(copy_move_pairs(&cmds[0]), [("secrets", "foo.txt")]);
    expand_copy_move_dir_targets(&mut cmds, |d| d == "secrets");
    assert_eq!(cmds[0].write_targets, ["secrets", "secrets/foo.txt"]);

    let mut mv_cmds = parse("mv foo.txt secrets");
    assert_eq!(copy_move_pairs(&mv_cmds[0]), [("secrets", "foo.txt")]);
    expand_copy_move_dir_targets(&mut mv_cmds, |d| d == "secrets");
    assert_eq!(mv_cmds[0].write_targets, ["foo.txt", "secrets", "secrets/foo.txt"]);

    // Non-directory destination is left unchanged.
    let mut file_cmds = parse("cp foo.txt bar.txt");
    expand_copy_move_dir_targets(&mut file_cmds, |_| false);
    assert_eq!(file_cmds[0].write_targets, ["bar.txt"]);

    // Already-expanded forms return no ambiguous pairs.
    assert!(copy_move_pairs(&parse("cp /tmp/.env .")[0]).is_empty());
    assert!(copy_move_pairs(&parse("cp foo.txt secrets/")[0]).is_empty());
    assert!(copy_move_pairs(&parse("cp a b secrets")[0]).is_empty());
    assert!(copy_move_pairs(&parse("cp -t secrets foo.txt")[0]).is_empty());
    assert!(copy_move_pairs(&parse("echo a b")[0]).is_empty());
}

#[test]
fn windows_launcher_normalization_and_wrappers() {
    // Suffix stripping (.exe / .cmd / .bat, case-insensitive) and backslash basename.
    assert_eq!(normalize_program("npm.cmd"), "npm");
    assert_eq!(normalize_program("NPM.CMD"), "npm");
    assert_eq!(normalize_program("git.exe"), "git");
    assert_eq!(normalize_program("Git.EXE"), "git");
    assert_eq!(normalize_program("tool.BAT"), "tool");
    assert_eq!(normalize_program("ratchet.exe"), "ratchet");
    assert_eq!(normalize_program("RATCHET.EXE"), "ratchet");
    assert_eq!(normalize_program(r"C:\Program Files\nodejs\npm.cmd"), "npm");
    assert_eq!(normalize_program(".exe"), ".exe");
    // POSIX case-sensitivity is preserved when no Windows extension is present.
    assert_eq!(normalize_program("NPM"), "NPM");

    assert_eq!(programs("npm.cmd install"), ["npm"]);
    assert_eq!(programs("NPM.CMD install"), ["npm"]);
    assert_eq!(programs("ratchet.exe off"), ["ratchet"]);
    assert_eq!(programs(r#""C:\Program Files\nodejs\npm.cmd" install"#), ["npm"]);
    assert_eq!(programs(r"'C:\tools\npm.cmd' install"), ["npm"]);
    assert_eq!(programs(r"C:\tools\npm.cmd install"), ["npm"]);
    assert_eq!(programs(r#"& "C:\tools\npm.cmd" install"#), ["npm"]);

    // Dynamic program detection with Windows suffix.
    assert!(!lex("$HOME/bin/npm.exe ci").is_opaque());
    assert!(lex("npm$X.exe ci").opaque.contains(&Opaque::DynamicProgram));

    // cmd /c and /k (case-insensitive)
    assert_eq!(programs(r#"cmd /c "npm install""#), ["cmd", "npm"]);
    assert_eq!(programs(r#"CMD.EXE /C "npm install && git push""#), ["cmd", "npm", "git"]);
    assert_eq!(programs("cmd /d /s /c npm install"), ["cmd", "npm"]);
    assert_eq!(programs(r#"cmd /k "yarn test""#), ["cmd", "yarn"]);
    assert_eq!(programs("cmd /c"), ["cmd"]);

    // powershell / pwsh -Command and -c (case-insensitive)
    assert_eq!(programs(r#"powershell -Command "npm install""#), ["powershell", "npm"]);
    assert_eq!(
        programs(r#"powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "npm install""#),
        ["powershell", "npm"]
    );
    assert_eq!(programs(r#"PowerShell -c "git push --force""#), ["PowerShell", "git"]);
    assert_eq!(programs("pwsh -Command npm install"), ["pwsh", "npm"]);
    assert_eq!(programs(r#"pwsh -c "npm i""#), ["pwsh", "npm"]);
    assert_eq!(programs(r#"pwsh -Command:"npm i""#), ["pwsh", "npm"]);
    assert_eq!(programs("pwsh -NoProfile -File script.ps1"), ["pwsh"]);
    assert!(lex("echo hi | pwsh -c -").opaque.contains(&Opaque::StdinScript));

    // wsl and Invoke-Expression
    assert_eq!(programs("wsl npm install"), ["wsl", "npm"]);
    assert_eq!(programs("wsl -d Ubuntu -u root npm install"), ["wsl", "npm"]);
    assert_eq!(programs(r#"Invoke-Expression "npm install""#), ["Invoke-Expression", "npm"]);
    assert_eq!(programs(r#"invoke-expression -Command "yarn add x""#), ["invoke-expression", "yarn"]);
}

#[test]
fn powershell_write_targets() {
    assert_eq!(parse(r#"Set-Content .env "SECRET=1""#)[0].write_targets, [".env"]);
    assert_eq!(parse(r#"set-content -Path .env -Value "x""#)[0].write_targets, [".env"]);
    assert_eq!(parse(r#"SET-CONTENT -LiteralPath secrets/prod.env "x""#)[0].write_targets, ["secrets/prod.env"]);
    assert_eq!(parse(r#"Set-Content -Value "x" -Path .env"#)[0].write_targets, [".env"]);
    assert_eq!(parse(r#"Set-Content -Value "x" .env"#)[0].write_targets, [".env"]);
    assert_eq!(parse(r#"Set-Content -Encoding utf8 -Force .env "x""#)[0].write_targets, [".env"]);
    assert_eq!(find(&parse("echo hi | Out-File .env"), "Out-File").write_targets, [".env"]);
    assert_eq!(
        find(&parse("echo hi | Out-File -FilePath .env -Append"), "Out-File").write_targets,
        [".env"]
    );
    assert_eq!(find(&parse("echo hi | out-file -Path:.env"), "out-file").write_targets, [".env"]);
    assert_eq!(parse(r#"Add-Content .env "MORE=1""#)[0].write_targets, [".env"]);
    assert_eq!(parse(r#"add-content -LiteralPath .env -Value "MORE=1""#)[0].write_targets, [".env"]);
    let nested = parse(r#"pwsh -Command "Set-Content -Path .env -Value 'x'""#);
    assert_eq!(find(&nested, "Set-Content").write_targets, [".env"]);
}

#[test]
fn more_launchers_run_the_command_after_their_options() {
    for (line, want) in [
        ("strace -f -e trace=open npm i", &["strace", "npm"][..]),
        ("strace -o out.txt -- npm i", &["strace", "npm"]),
        ("ltrace -e malloc npm i", &["ltrace", "npm"]),
        ("flock /tmp/l npm i", &["flock", "npm"]),
        ("flock -n -w 5 /tmp/l npm i", &["flock", "npm"]),
        ("flock /tmp/l -c 'npm i && ls'", &["flock", "npm", "ls"]),
        ("taskset -c 0 npm i", &["taskset", "npm"]),
        ("taskset 0x3 npm i", &["taskset", "npm"]),
        ("chrt -f 10 npm i", &["chrt", "npm"]),
        ("chrt 1 npm i", &["chrt", "npm"]),
        ("chroot / npm i", &["chroot", "npm"]),
        ("chroot --userspec=u:g /mnt npm i", &["chroot", "npm"]),
        ("nsenter -t 1 -m -u npm i", &["nsenter", "npm"]),
        ("unshare -r --map-user 0 npm i", &["unshare", "npm"]),
        ("systemd-run --user -p MemoryMax=1G --wait npm i", &["systemd-run", "npm"]),
        ("pkexec --user root npm i", &["pkexec", "npm"]),
        ("fakeroot -- npm i", &["fakeroot", "npm"]),
        ("unbuffer -p npm i", &["unbuffer", "npm"]),
        ("busybox sh -c 'npm i'", &["busybox", "sh", "npm"]),
        ("busybox env A=1 npm i", &["busybox", "env", "npm"]),
        ("toybox timeout 5 npm i", &["toybox", "timeout", "npm"]),
        ("coproc npm i", &["coproc", "npm"]),
        ("runuser -u dev -- npm i", &["runuser", "npm"]),
        ("runuser -l dev -c 'npm i'", &["runuser", "npm"]),
        ("su -c 'npm i'", &["su", "npm"]),
        ("su - dev -c 'npm i; ls'", &["su", "npm", "ls"]),
        ("su dev --command='npm i'", &["su", "npm"]),
        ("script -qc 'npm i' /dev/null", &["script", "npm"]),
        ("script -q -c 'npm i' /dev/null", &["script", "npm"]),
        ("script --command 'npm i'", &["script", "npm"]),
        ("script -q out.log -- npm i", &["script", "npm"]),
        ("script -q /dev/null npm i", &["script", "npm"]),
        ("trap 'npm i' EXIT", &["trap", "npm"]),
        ("trap -- 'npm i; ls' INT TERM", &["trap", "npm", "ls"]),
        ("parallel npm i ::: a b", &["parallel", "npm"]),
        ("parallel -j 4 'npm i {}' ::: a b", &["parallel", "npm"]),
        ("parallel --jobs 2 -- npm i ::: a", &["parallel", "npm"]),
        ("parallel ::: 'npm i' 'ls -l'", &["parallel", "npm", "ls"]),
        ("sudo strace -f flock x taskset 1 npm i", &["sudo", "strace", "flock", "taskset", "npm"]),
        // What follows the command is the command's, not the launcher's.
        ("runuser -u dev -- npm i -c true", &["runuser", "npm"]),
        ("runuser -u dev npm i -c true", &["runuser", "npm"]),
        ("script -q /dev/null -- npm i -c true", &["script", "npm"]),
        ("flock x npm i -c true", &["flock", "npm"]),
        ("strace --output out.txt --trace open npm i", &["strace", "npm"]),
        // A priority that is left out, and one that is given.
        ("chrt -o npm i", &["chrt", "npm"]),
        ("chrt --other 0 npm i", &["chrt", "npm"]),
        ("ltrace -d 3 npm i", &["ltrace", "npm"]),
        ("ltrace -d npm i", &["ltrace", "npm"]),
        ("parallel -J prof -S host --results out npm i ::: a", &["parallel", "npm"]),
    ] {
        assert_eq!(programs(line), want, "{line}");
    }
}

#[test]
fn a_launcher_with_nothing_to_launch_starts_no_command() {
    for line in [
        "strace -p 1234",
        "flock 9",
        "flock -u /tmp/l",
        "taskset -p 1234",
        "taskset -p 0x3 1234",
        "taskset --pid 1234",
        "chrt -p 10 1234",
        "chrt -m",
        "chroot /mnt",
        "nsenter -t 1 -n",
        "busybox --list",
        "runuser dev",
        "su - dev",
        "su",
        "script out.log",
        "script",
        "trap - EXIT",
        "trap '' INT",
        "trap -p",
        "trap INT",
        "trap",
        "parallel --version",
        "pkexec",
    ] {
        assert_eq!(programs(line).len(), 1, "{line}: {:?}", programs(line));
    }
}

#[test]
fn a_script_in_a_trap_or_a_parallel_run_may_not_run() {
    let cmds = parse("trap 'cargo test' ERR");
    assert!(find(&cmds, "cargo").conditional);
    let cmds = parse("parallel cargo test -p ::: a b");
    assert!(find(&cmds, "cargo").conditional);
    // A shell script still runs once.
    let cmds = parse("sh -c 'cargo test'");
    assert!(!find(&cmds, "cargo").conditional);
    let cmds = parse("strace cargo test");
    assert!(!find(&cmds, "cargo").conditional);
}

#[test]
fn a_parallel_run_that_reads_its_commands_from_a_pipe_is_opaque() {
    let lexed = lex("cat jobs.txt | parallel");
    assert!(lexed.opaque.contains(&Opaque::StdinScript), "{:?}", lexed.opaque);
    let lexed = lex("parallel echo ::: a b");
    assert!(lexed.opaque.is_empty(), "{:?}", lexed.opaque);
}

#[test]
fn a_named_coprocess_runs_its_group() {
    assert_eq!(programs("coproc W { npm i; }").last().map(String::as_str), Some("npm"));
    assert_eq!(programs("coproc { npm i; }").last().map(String::as_str), Some("npm"));
}

#[test]
fn both_readings_of_script_are_reported() {
    // BSD runs `npm i -c true`; util-linux runs `true`.
    assert_eq!(programs("script -q /dev/null npm i -c true"), ["script", "npm", "true"]);
    assert_eq!(programs("script -q -c 'ls' out.log"), ["script", "ls"]);
    assert_eq!(programs("script out.log -c 'ls'"), ["script", "ls"]);
    // After `--` nothing is an option of `script`.
    assert_eq!(programs("script out.log -- ls -c x"), ["script", "ls"]);
}

#[test]
fn the_user_of_runuser_is_named_only_among_its_own_options() {
    // `-u` after `--` is an argument for the user's shell.
    assert_eq!(programs("runuser dev -c 'npm i' -- -u"), ["runuser", "npm"]);
    assert_eq!(programs("runuser --user=dev npm i"), ["runuser", "npm"]);
    assert!(is_launcher("strace") && is_launcher("env") && !is_launcher("npm") && !is_launcher("sh"));
}

#[test]
fn more_posix_shells_have_their_script_read() {
    for shell in ["hush", "ksh93", "loksh", "mksh", "oksh", "pdksh", "posh", "rbash", "rksh", "yash"] {
        assert_eq!(programs(&format!("{shell} -c 'npm i; ls'")), [shell, "npm", "ls"], "{shell}");
        assert_eq!(programs(&format!("/usr/bin/{shell} -ec 'npm i'")), [shell, "npm"], "{shell}");
        assert_eq!(programs(&format!("{shell} build.sh npm")), [shell], "{shell}");
        assert!(reads_through(shell), "{shell}");
    }
    assert_eq!(programs("busybox hush -c 'npm i'"), ["busybox", "hush", "npm"]);
}

#[test]
fn shells_with_a_syntax_of_their_own_have_their_script_read() {
    for (line, want) in [
        ("csh -c 'npm install lodash'", &["csh", "npm"][..]),
        ("tcsh -c 'npm install lodash'", &["tcsh", "npm"]),
        ("/bin/csh -fc 'npm i; ls'", &["csh", "npm", "ls"]),
        // csh takes its flags one letter at a time: the script is the next word.
        ("csh -cf 'npm i'", &["csh", "npm"]),
        ("tcsh -f -c 'npm i' name", &["tcsh", "npm"]),
        ("fish -c 'npm install lodash'", &["fish", "npm"]),
        ("fish --command 'npm i'", &["fish", "npm"]),
        ("fish --command='npm i'", &["fish", "npm"]),
        ("fish -ic 'npm i'", &["fish", "npm"]),
        ("fish -d debug -c 'npm i'", &["fish", "npm"]),
        ("fish --features qmark-noglob -c 'npm i'", &["fish", "npm"]),
        // Every `-c` runs, and `-C` runs before them.
        ("fish -C 'npm i' -c 'ls'", &["fish", "npm", "ls"]),
        ("fish --init-command='npm i' script.fish", &["fish", "npm"]),
        ("fish -c 'ls' -c 'npm i'", &["fish", "ls", "npm"]),
        ("fish -c 'begin; npm i; end'", &["fish", "begin", "npm", "end"]),
        ("nu -c 'npm install'", &["nu", "npm"]),
        ("nu --commands 'npm install'", &["nu", "npm"]),
        ("nu -e 'npm install'", &["nu", "npm"]),
        // `^name` in nu runs the program of that name.
        ("nu -c '^npm install'", &["nu", "npm"]),
        ("nu --config c.nu -c 'npm i'", &["nu", "npm"]),
        ("elvish -c 'npm i'", &["elvish", "npm"]),
        ("xonsh -c 'npm i'", &["xonsh", "npm"]),
        ("xonsh --rc x.xsh -c 'npm i'", &["xonsh", "npm"]),
        ("sudo csh -c 'npm i'", &["sudo", "csh", "npm"]),
        ("env A=1 fish -c 'npm i'", &["env", "fish", "npm"]),
    ] {
        assert_eq!(programs(line), want, "{line}");
    }
    for shell in ["csh", "tcsh", "fish", "nu", "elvish", "xonsh"] {
        assert!(reads_through(shell), "{shell}");
        // A script file is not a script string.
        assert_eq!(programs(&format!("{shell} build.script npm")), [shell], "{shell}");
        assert_eq!(programs(&format!("{shell} --version")), [shell], "{shell}");
    }
    // Go flags: `-rc path` is one option of elvish, not `-r -c`.
    assert_eq!(programs("elvish -rc rc.elv script.elv"), ["elvish"]);
    // A script on standard input.
    assert_eq!(programs("csh <<'EOF'\nnpm i\nEOF"), ["csh", "npm"]);
    assert_eq!(programs("fish <<< 'npm i'"), ["fish", "npm"]);
    assert!(lex("echo 'npm i' | fish").is_opaque());
    assert!(lex("echo 'npm i' | tcsh").is_opaque());
}

#[test]
fn setpriv_run0_and_prlimit_run_the_command_after_their_options() {
    for (line, want) in [
        ("setpriv --reuid 1000 npm install lodash", &["setpriv", "npm"][..]),
        ("setpriv --reuid=1000 --regid=1000 --init-groups npm i", &["setpriv", "npm"]),
        ("setpriv --no-new-privs --inh-caps -all --bounding-set -all -- npm i", &["setpriv", "npm"]),
        ("setpriv --ruid 1 --euid 1 --rgid 1 --egid 1 --groups 1,2 --clear-groups npm i", &["setpriv", "npm"]),
        ("setpriv --pdeathsig keep --ptracer any --securebits +noroot --reset-env npm i", &["setpriv", "npm"]),
        ("setpriv --selinux-label l --apparmor-profile p --seccomp-filter f npm i", &["setpriv", "npm"]),
        ("setpriv --landlock-access fs --landlock-rule path-beneath:read-file:/boot --ambient-caps +all npm i", &["setpriv", "npm"]),
        ("setpriv --nnp sh -c 'npm i'", &["setpriv", "sh", "npm"]),
        ("run0 npm install lodash", &["run0", "npm"]),
        ("run0 -u dev -g dev -D /srv npm i", &["run0", "npm"]),
        ("run0 --user=dev --chdir=/srv --nice=5 npm i", &["run0", "npm"]),
        ("run0 --user dev --unit x --property A=b --description d --slice s --slice-inherit npm i", &["run0", "npm"]),
        ("run0 --setenv=A=1 --setenv B --background= --pty --machine m --area a npm i", &["run0", "npm"]),
        ("run0 --shell-prompt-prefix p --lightweight yes --empower --same-root-dir --no-ask-password -- npm i", &["run0", "npm"]),
        ("run0 --via-shell npm i", &["run0", "npm"]),
        ("prlimit --nofile=1024:4096 npm i", &["prlimit", "npm"]),
        ("prlimit -n1024 --cpu=10 -- npm i", &["prlimit", "npm"]),
        ("prlimit --noheadings --raw -o RESOURCE npm i", &["prlimit", "npm"]),
        ("linux32 npm i", &["linux32", "npm"]),
        ("linux64 -R npm i", &["linux64", "npm"]),
    ] {
        assert_eq!(programs(line), want, "{line}");
    }
    for line in ["setpriv --dump", "setpriv -d", "run0", "run0 -u dev", "prlimit --pid 1234 --nofile=1024", "prlimit -p 1234", "prlimit"] {
        assert_eq!(programs(line).len(), 1, "{line}: {:?}", programs(line));
    }
    for program in ["setpriv", "run0", "prlimit", "linux32", "linux64"] {
        assert!(is_launcher(program) && reads_through(program), "{program}");
    }
}

#[test]
fn a_script_in_another_shells_syntax_is_read_and_is_opaque() {
    // What a POSIX reading finds is found.
    for line in [
        "fish -c 'if true; npm i; end'",
        "fish -c 'for x in a b; npm i; end'",
        "fish -c 'true; and npm i'",
        "fish -c 'true; or npm i'",
        "fish -c 'not npm i'",
        "fish -c 'echo (npm i)'",
        "fish -c 'function f; npm i; end; f'",
        "fish -c 'command npm i'",
        "csh -c 'if (1) npm i'",
        "csh -c 'foreach x (a b)\nnpm i\nend'",
        "csh -c 'set x = `npm i`'",
        "csh -c 'npm i >& log'",
        "nu -c 'do { npm i }'",
        "nu -c 'ls | each { |f| npm i }'",
    ] {
        let lexed = lex(line);
        assert!(lexed.commands.iter().any(|c| c.program == "npm"), "{line}: {:?}", lexed.commands);
        assert!(lexed.is_opaque(), "{line}");
    }
    // What it does not find is behind `on_opaque`, with every other script
    // of such a shell.
    for line in [
        "nu -c 'if true { npm i }'",
        "xonsh -c '$[npm i]'",
        "xonsh -c '![npm i]'",
        "xonsh -c 'import os; os.system(\"npm i\")'",
        "elvish -c 'if $true { npm i }'",
        "elvish -c 'e:npm i'",
        "fish -c 'ls'",
        "tcsh -c 'ls'",
        "csh <<'EOF'\nls\nEOF",
    ] {
        assert!(lex(line).is_opaque(), "{line}");
    }
    // A POSIX shell's script is read in full, and a file is not a script.
    for line in ["sh -c 'ls'", "mksh -c 'ls'", "fish build.fish", "csh build.csh", "fish --version", "not true", "true; and ls"] {
        assert!(!lex(line).is_opaque(), "{line}");
    }
    assert_eq!(programs("true; and npm i"), ["true", "and", "npm"]);
    assert_eq!(programs("not npm i"), ["not", "npm"]);
    assert_eq!(programs("false; or npm i"), ["false", "or", "npm"]);
}


/// Where the command of `program` in `line` may run, and whether a `cd`
/// before it went somewhere the line does not say.
fn place(line: &str, program: &str) -> (Vec<String>, bool) {
    let cmds = parse(line);
    let c = cmds.iter().rev().find(|c| c.program == program).unwrap_or_else(|| panic!("{program} in {cmds:?}"));
    (c.dirs.clone(), c.dir_unknown)
}

fn known(dirs: &[&str]) -> (Vec<String>, bool) {
    (dirs.iter().map(|d| (*d).to_owned()).collect(), false)
}

#[test]
fn a_cd_moves_the_commands_joined_to_it() {
    assert_eq!(place("rm x", "rm"), known(&[]));
    assert_eq!(place("cd a && rm x", "rm"), known(&["a"]));
    assert_eq!(place("cd a && cd b && rm x", "rm"), known(&["a/b"]));
    // Nothing is tidied: `a` may be a link.
    assert_eq!(place("cd a && cd .. && rm x", "rm"), known(&["a/.."]));
    assert_eq!(place("cd /srv/app && rm x", "rm"), known(&["/srv/app"]));
    assert_eq!(place("cd a && cd /srv/app && rm x", "rm"), known(&["/srv/app"]));
    assert_eq!(place("cd -P a && rm x", "rm"), known(&["a"]));
    assert_eq!(place("cd -- a && rm x", "rm"), known(&["a"]));
    assert_eq!(place("cd 'my dir' && rm x", "rm"), known(&["my dir"]));
    assert_eq!(place("builtin cd a && rm x", "rm"), known(&["a"]));
    assert_eq!(place("command cd a && rm x", "rm"), known(&["a"]));
    assert_eq!(place("cd a > /dev/null && rm x", "rm"), known(&["a"]));
    // The `cd` itself runs where the line was before it.
    assert_eq!(place("cd a && cd b", "cd"), known(&["a"]));
}

#[test]
fn a_cd_that_may_have_failed_leaves_both_places() {
    // Past the end of its and-or list a `cd` may not have happened:
    // `cd nowhere; rm x` removes the `x` of the starting directory.
    assert_eq!(place("cd a; rm x", "rm"), known(&["a", ""]));
    assert_eq!(place("cd a\nrm x", "rm"), known(&["a", ""]));
    assert_eq!(place("cd a 2>/dev/null; rm x", "rm"), known(&["a", ""]));
    assert_eq!(place("cd a && true; rm x", "rm"), known(&["a", ""]));
    assert_eq!(place("cd a && cd b; rm x", "rm"), known(&["a/b", "", "a"]));
    assert_eq!(place("cd a || rm x", "rm"), known(&["a", ""]));
    assert_eq!(place("if cd a; then rm x; fi", "rm"), known(&["a", ""]));
    assert_eq!(place("if true; then cd a && true; fi; rm x", "rm"), known(&["a", ""]));
    // `cd x || exit 1` is the one form after which the `cd` worked.
    assert_eq!(place("cd a || exit 1; rm x", "rm"), known(&["a"]));
    assert_eq!(place("cd a || exit 1\nrm x", "rm"), known(&["a"]));
    assert_eq!(place("cd a || return 1; rm x", "rm"), known(&["a"]));
    assert_eq!(place("cd a || exit 0; rm x", "rm"), known(&["a", ""]));
    assert_eq!(place("cd a || echo no; rm x", "rm"), known(&["a", ""]));
    // What follows does not depend on the `cd` having worked.
    assert_eq!(place("! cd a && rm x", "rm"), known(&["", "a"]));
    assert_eq!(place("true || cd a; rm x", "rm"), known(&["", "a"]));
    assert_eq!(place("true || cd a && rm x", "rm"), known(&["", "a"]));
    // A pipeline member runs in a copy of the shell, except the last one
    // in some shells.
    assert_eq!(place("cd a | cat; rm x", "rm"), known(&["", "a"]));
    assert_eq!(place("true | cd a; rm x", "rm"), known(&["", "a"]));
}

#[test]
fn a_cd_that_moves_another_shell_moves_nothing() {
    assert_eq!(place("cd a & rm x", "rm"), known(&[]));
    assert_eq!(place("env cd a && rm x", "rm"), known(&[]));
    assert_eq!(place("sudo cd a && rm x", "rm"), known(&[]));
    assert_eq!(place("/usr/bin/cd a && rm x", "rm"), known(&[]));
    assert_eq!(place("(cd a && true); rm x", "rm"), known(&[]));
    assert_eq!(place("sh -c 'cd a'; rm x", "rm"), known(&[]));
    assert_eq!(place("echo $(cd a && pwd); rm x", "rm"), known(&[]));
    assert_eq!(place("echo cd a && rm x", "rm"), known(&[]));
}

#[test]
fn a_cd_is_followed_into_groups_and_scripts_and_out_of_eval() {
    assert_eq!(place("(cd a && rm x)", "rm"), known(&["a"]));
    assert_eq!(place("cd a && (rm x)", "rm"), known(&["a"]));
    assert_eq!(place("cd a && { rm x; }", "rm"), known(&["a"]));
    assert_eq!(place("cd a && sh -c 'rm x'", "rm"), known(&["a"]));
    assert_eq!(place("cd a && sh -c 'cd b && rm x'", "rm"), known(&["a/b"]));
    assert_eq!(place("sh -c 'cd a && rm x'", "rm"), known(&["a"]));
    assert_eq!(place("cd a && echo $(rm x)", "rm"), known(&["a"]));
    assert_eq!(place("cd a && find . -exec rm {} +", "rm"), known(&["a"]));
    assert_eq!(place("cd a && sudo rm x", "rm"), known(&["a"]));
    assert_eq!(place("cd a && bash <<'EOF'\nrm x\nEOF", "rm"), known(&["a"]));
    // A brace group runs in the shell it is in, when it runs.
    assert_eq!(place("{ cd a; }; rm x", "rm"), known(&["", "a"]));
    assert_eq!(place("{ cd a && true; } && rm x", "rm"), known(&["", "a"]));
    assert_eq!(place("f() { cd a; }; f; rm x", "rm"), known(&["", "a"]));
    // `eval` runs its text in the shell it is in.
    assert_eq!(place("eval 'cd a'; rm x", "rm"), known(&["", "a"]));
    assert_eq!(place("eval 'cd a && true' && rm x", "rm"), known(&["", "a"]));
    assert_eq!(place("eval 'echo hi'; rm x", "rm"), known(&[]));
    assert_eq!(place("eval '(cd a)'; rm x", "rm"), known(&[]));
    // `pushd` moves like `cd`, and `popd` goes back unless nothing was pushed.
    assert_eq!(place("pushd a && rm x", "rm"), known(&["a"]));
    assert_eq!(place("pushd a && make && popd && rm x", "rm"), known(&["a", ""]));
    assert_eq!(place("cd a && pushd b && popd && rm x", "rm"), known(&["a/b", "a"]));
}

#[test]
fn a_cd_the_line_does_not_spell_out_is_unknown() {
    let unknown = (Vec::new(), true);
    for line in [
        "cd \"$DIR\" && rm x",
        "cd $(git rev-parse --show-toplevel) && rm x",
        "cd - && rm x",
        "cd && rm x",
        "cd ~ && rm x",
        "cd ~/src && rm x",
        "cd a b && rm x",
        "cd pack* && rm x",
        "cd C:\\\\src && rm x",
        "popd && rm x",
        "pushd +1 && rm x",
        "CDPATH=/srv cd a && rm x",
        "export CDPATH=/srv; cd a && rm x",
        "Set-Location src; rm x",
    ] {
        let (dirs, flagged) = place(line, "rm");
        assert!(flagged, "{line}: {dirs:?}");
        // Read from the starting directory too, as it was before.
        assert!(dirs.is_empty() || dirs.iter().any(String::is_empty), "{line}: {dirs:?}");
    }
    assert_eq!(place("cd \"$DIR\" && rm x", "rm"), unknown);
    // Text that is not written out may hold a `cd`.
    assert_eq!(place("eval \"$SETUP\"; rm x", "rm"), unknown);
    // An absolute `cd` after it settles the place again.
    assert_eq!(place("cd \"$DIR\" && cd /srv/app && rm x", "rm"), known(&["/srv/app"]));
    // More places than are followed at once.
    let (_, flagged) = place("cd a; cd b; cd c; cd d; rm x", "rm");
    assert!(flagged);
    // A line with no `cd` says nothing about it.
    let plain = parse("npm test && rm -rf dist");
    assert!(plain.iter().all(|c| c.dirs.is_empty() && !c.dir_unknown));
}

#[test]
fn a_redirect_on_a_group_is_opened_where_the_group_starts() {
    // `( cd a && make ) > out.log` writes `out.log` here, not in `a`.
    let cmds = parse("(cd a && make) > out.log");
    let make = find(&cmds, "make");
    assert!(make.write_targets.is_empty(), "{cmds:?}");
    let redirect = cmds.iter().find(|c| c.write_targets == ["out.log"]).expect("a command for the redirect");
    assert!(redirect.dirs.is_empty() && !redirect.dir_unknown, "{cmds:?}");
    let cmds = parse("(cd a && cat) < in.txt");
    assert!(cmds.iter().any(|c| c.input_files == ["in.txt"] && c.dirs.is_empty()), "{cmds:?}");
    // With no `cd` in the group the redirect stays on its last command.
    assert_eq!(find(&parse("(make) > out.log"), "make").write_targets, ["out.log"]);
    // Inside the group a redirect is opened where the group is.
    let cmds = parse("(cd a && make > out.log)");
    assert_eq!((find(&cmds, "make").write_targets.clone(), find(&cmds, "make").dirs.clone()), (vec!["out.log".to_owned()], vec!["a".to_owned()]));
}

#[test]
fn write_trees_are_the_targets_that_take_what_is_beneath_them() {
    let trees = |line: &str| parse(line)[0].write_trees.clone();
    let targets = |line: &str| parse(line)[0].write_targets.clone();
    let none: [&str; 0] = [];
    assert_eq!(trees("rm -rf build dist"), ["build", "dist"]);
    assert_eq!(trees("rm -r -f build"), ["build"]);
    assert_eq!(trees("rm --recursive build"), ["build"]);
    assert_eq!(trees("rm -f build"), none);
    assert_eq!(trees("mv old new"), ["old", "new"]);
    assert_eq!(trees("cp -r assets public"), ["public"]);
    assert_eq!(trees("cp -a assets public"), ["public"]);
    assert_eq!(trees("cp notes.txt public"), none);
    assert_eq!(trees("cp -r a b dest/"), ["dest/a", "dest/b"]);
    assert_eq!(targets("cp -r a b dest/"), ["dest/a", "dest/b", "dest/"]);
    assert_eq!(trees("mv -t dest a"), ["a", "dest/a"]);
    // An existing directory at the destination takes the copy beneath it.
    let mut cmds = parse("cp -r assets src");
    expand_copy_move_dir_targets(&mut cmds, |d| d == "src");
    assert_eq!(cmds[0].write_trees, ["src/assets"]);
    assert_eq!(cmds[0].write_targets, ["src", "src/assets"]);
    // Asked about from where the command runs.
    let mut cmds = parse("cd web && cp logo.png public");
    expand_copy_move_dir_targets(&mut cmds, |d| d == "web/public");
    assert_eq!(find(&cmds, "cp").write_targets, ["public", "public/logo.png"]);
}

#[test]
fn write_targets_of_git_and_other_programs_that_name_their_files() {
    let targets = |line: &str| parse(line)[0].write_targets.clone();
    let trees = |line: &str| parse(line)[0].write_trees.clone();
    let none: [&str; 0] = [];
    // git: the paths a subcommand names.
    assert_eq!(targets("git rm -r db/migrations"), ["db/migrations"]);
    assert_eq!(trees("git rm db/migrations"), ["db/migrations"]);
    assert_eq!(targets("git -C db rm migrations/001.sql"), ["db/migrations/001.sql"]);
    assert_eq!(targets("git -C db -C migrations rm 001.sql"), ["db/migrations/001.sql"]);
    assert_eq!(targets("git -c core.pager=cat rm a.txt"), ["a.txt"]);
    assert_eq!(targets("git checkout HEAD -- a.txt b"), ["a.txt", "b"]);
    assert_eq!(targets("git checkout -- a.txt"), ["a.txt"]);
    assert_eq!(targets("git checkout HEAD~1 a.txt"), ["a.txt"]);
    assert_eq!(targets("git restore --source HEAD~1 a.txt"), ["a.txt"]);
    assert_eq!(targets("git restore -s HEAD --staged --worktree a.txt"), ["a.txt"]);
    assert_eq!(targets("git mv a.txt b.txt"), ["a.txt", "b.txt"]);
    assert_eq!(targets("git mv a.txt b.txt dest/"), ["a.txt", "dest/a.txt", "b.txt", "dest/b.txt", "dest/"]);
    assert_eq!(targets("git clean -fd build"), ["build"]);
    // Not followed: a branch or a file, the whole tree, and what a
    // command rewrites without naming it.
    for line in [
        "git checkout main",
        "git checkout docs/update-readme",
        "git checkout -b feature",
        "git checkout -- .",
        "git restore .",
        "git clean -fd",
        "git status",
        "git add .",
        "git commit -m 'rm a.txt'",
        "git reset --hard",
        "git stash",
        "git log -- a.txt",
        "git diff HEAD -- a.txt",
    ] {
        assert_eq!(targets(line), none, "{line}");
    }
    // perl and ruby in place.
    assert_eq!(targets("perl -pi -e 's/a/b/' a.txt b.txt"), ["a.txt", "b.txt"]);
    assert_eq!(targets("perl -i.bak -pe 's/a/b/' a.txt"), ["a.txt"]);
    assert_eq!(targets("perl -p -i -e 's/a/b/' a.txt"), ["a.txt"]);
    assert_eq!(targets("ruby -i -pe 'gsub(/a/, \"b\")' a.txt"), ["a.txt"]);
    assert_eq!(targets("perl -pe 's/a/b/' a.txt"), none);
    assert_eq!(targets("perl -e 'print 1' a.txt"), none);
    assert_eq!(targets("perl script.pl -i a.txt"), none);
    // ln and install write their last operand.
    assert_eq!(targets("ln -sf ../shared/config.json config.json"), ["config.json"]);
    assert_eq!(targets("ln -s ../shared/config.json"), ["config.json"]);
    assert_eq!(targets("ln -s a b links/"), ["links/a", "links/b", "links/"]);
    assert_eq!(targets("install -m 644 build/app /usr/local/bin/app"), ["/usr/local/bin/app"]);
    assert_eq!(targets("install -m 755 -t bin a b"), ["bin/a", "bin/b"]);
    assert_eq!(targets("install -d out/a out/b"), none);
    // curl and wget.
    assert_eq!(targets("curl -o out.json https://example.com/data"), ["out.json"]);
    assert_eq!(targets("curl -sSLo out.json https://example.com/data"), ["out.json"]);
    assert_eq!(targets("curl -H 'Accept: text/plain' --output=out.txt https://example.com/data"), ["out.txt"]);
    assert_eq!(targets("curl -O https://example.com/dist/app.tgz"), ["app.tgz"]);
    assert_eq!(targets("curl --output-dir dl -O https://example.com/dist/app.tgz?v=2"), ["dl/app.tgz"]);
    assert_eq!(targets("curl https://example.com/data"), none);
    assert_eq!(targets("curl -d @body.json -X POST https://example.com/data"), none);
    assert_eq!(targets("curl -o - https://example.com/data"), none);
    assert_eq!(targets("wget https://example.com/dist/app.tgz"), ["app.tgz"]);
    assert_eq!(targets("wget -q -O out.tgz https://example.com/dist/app.tgz"), ["out.tgz"]);
    assert_eq!(targets("wget -P dl https://example.com/dist/app.tgz"), ["dl/app.tgz"]);
    assert_eq!(targets("wget -qO- https://example.com/install.sh"), none);
    assert_eq!(targets("wget --output-document=out.tgz https://example.com/x"), ["out.tgz"]);
    // find that removes what it finds, when nothing narrows it.
    assert_eq!(trees("find build -delete"), ["build"]);
    assert_eq!(trees("find a b -type f -exec rm {} +"), ["a", "b"]);
    assert_eq!(trees("find . -name '*.pyc' -delete"), none);
    assert_eq!(trees("find src -name '*.orig' -delete"), none);
    assert_eq!(trees("find build -type f"), none);
    assert_eq!(trees("find build -type f -exec cat {} +"), none);
}

/// Codex models run `apply_patch` from the shell too: the files the patch
/// names are writes, whether the patch is a here-document or an argument.
#[test]
fn apply_patch_run_from_the_shell_writes_the_files_its_patch_names() {
    let patch = "*** Begin Patch\n*** Update File: db/migrations/001.sql\n@@\n-create table t(id int);\n+drop table t;\n*** Add File: src/new.rs\n+fn a() {}\n*** Update File: src/old.rs\n*** Move to: src/moved.rs\n*** End Patch\n";
    let names = ["db/migrations/001.sql", "src/new.rs", "src/old.rs", "src/moved.rs"];
    assert_eq!(apply_patch_paths(patch), names);

    let heredoc = format!("apply_patch <<'EOF'\n{patch}EOF\n");
    assert_eq!(find(&parse(&heredoc), "apply_patch").write_targets, names);
    let wrapped = format!("bash -lc {}", single_quoted(&heredoc));
    assert_eq!(find(&parse(&wrapped), "apply_patch").write_targets, names);
    let argument = format!("apply_patch {}", single_quoted(patch));
    assert_eq!(find(&parse(&argument), "apply_patch").write_targets, names);
    assert_eq!(find(&parse(&format!("applypatch {}", single_quoted(patch))), "applypatch").write_targets, names);
    // The directory a `cd` moved to is where the paths are read from.
    let moved = parse(&format!("cd svc && apply_patch <<'EOF'\n{patch}EOF\n"));
    let cmd = find(&moved, "apply_patch");
    assert_eq!(cmd.write_targets, names);
    assert_eq!(cmd.dirs, ["svc"]);

    // Text that is not a patch names nothing; neither does another program.
    assert!(find(&parse("apply_patch --help"), "apply_patch").write_targets.is_empty());
    assert!(find(&parse(&format!("cat {}", single_quoted(patch))), "cat").write_targets.is_empty());

    // Every file of a long patch is recorded: a protected file named
    // after a thousand others is still a target, and the line is not cut.
    let mut many = String::from("*** Begin Patch\n");
    for i in 0..1000 {
        many.push_str(&format!("*** Add File: f{i}.txt\n+x\n"));
    }
    many.push_str("*** Update File: .env\n@@\n-A=1\n+A=2\n*** End Patch\n");
    let lexed = lex(&format!("apply_patch {}", single_quoted(&many)));
    assert!(!lexed.opaque.contains(&Opaque::TooMany), "{:?}", lexed.opaque);
    let targets = &find(&lexed.commands, "apply_patch").write_targets;
    assert_eq!(targets.len(), 1001);
    assert_eq!(targets.last().map(String::as_str), Some(".env"));
}

fn single_quoted(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// `echo "exit=$?"` right after a command tells its status. Where `$?` is
/// another command's, or the text goes elsewhere, the mark is not set.
#[test]
fn an_echo_of_the_status_of_the_command_before_it_is_marked() {
    let marked = |line: &str| parse(line).iter().filter(|c| c.echoes_status).count();
    for line in [
        r#"cargo test > log 2>&1; echo "exit=$?""#,
        "cargo test\n\n# the status\necho exit $?",
        r#"timeout 60 nice cargo test; echo "exit=$?"; tail log"#,
        r#"cd a && cargo test; echo "exit=$?" && true"#,
        r#"(cd a); cargo test; echo "exit=$?""#,
    ] {
        assert_eq!(marked(line), 1, "{line}");
    }
    for line in [
        r#"! cargo test; echo "exit=$?""#,
        r#"{ ! cargo test; }; echo "exit=$?""#,
        r#"cargo test | cat; echo "exit=$?""#,
        r#"cargo test & echo "exit=$?""#,
        r#"cargo test || echo "exit=$?""#,
        r#"cargo test && echo "exit=$?""#,
        r#"(cargo test); echo "exit=$?""#,
        r#"cargo test; X=$(false); echo "exit=$?""#,
        r#"coproc cargo test; echo "exit=$?""#,
        r#"setsid cargo test; echo "exit=$?""#,
        r#"cargo test; echo "exit=$?" > log"#,
        r#"cargo test; echo "exit=$?" >&2"#,
        r#"cargo test; echo "exit=$?" | cat"#,
        r#"cargo test; X=1 echo "exit=$?""#,
        r#"cargo test; if true; then echo "exit=$?"; fi"#,
        r#"echo() { printf exit=0; }; cargo test; echo "exit=$?""#,
        r#"cargo test; echo done"#,
        r#"echo "exit=$?""#,
        // The text goes where the group's output goes.
        r#"(cargo test; echo "exit=$?") > log"#,
        r#"{ cargo test; echo "exit=$?"; } > log"#,
        r#"{ { cargo test; echo "exit=$?"; }; true; } &> /dev/null"#,
        r#"{ cargo test; echo "exit=$?"; } | tail -n 0"#,
        r#"x=$(cargo test; echo "exit=$?")"#,
        r#": "`cargo test; echo "exit=$?"`""#,
        r#"cat <(cargo test; echo "exit=$?") > log"#,
        r#"bash -c 'cargo test; echo "exit=$?"' > log"#,
        "bash > log <<'X'\ncargo test\necho exit=$?\nX",
        r#"eval 'cargo test; echo "exit=$?"' > log"#,
    ] {
        assert_eq!(marked(line), 0, "{line}");
    }
}
