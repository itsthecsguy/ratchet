//! 0.7.1: command lines whose reading let a command or a write past a rule.

use crate::common::{is_deny, TestRepo};

const AGENTS: &str = "# Rules

## no-force-push

```rule
when: run
level: enforce
deny: git push --force *
ok: git push
bad: git push --force origin
```

## no-npm

```rule
when: run
level: enforce
deny: npm *
ok: pnpm install
bad: npm install
```

## no-env-writes

```rule
when: write
level: enforce
deny: .env
ok: src/a.ts
bad: .env
```
";

/// The hook denies each of `denied` and is silent on each of `allowed`.
fn hook_answers(tag: &str, denied: &[&str], allowed: &[&str]) {
    let repo = TestRepo::new("v071-shell", tag);
    repo.write("AGENTS.md", AGENTS);
    repo.commit("init");
    for line in denied {
        let out = repo.pre_bash(line, "toolu_1");
        assert!(is_deny(&out), "let through: {line}\n{}", out.combined());
    }
    for line in allowed {
        let out = repo.pre_bash(line, "toolu_1");
        assert!(out.code == 0 && !is_deny(&out), "denied: {line}\n{}", out.combined());
    }
}

#[test]
fn a_commit_message_in_a_here_document_hides_no_command_after_it() {
    let with = |body: &str, after: &str| format!("git commit -m \"$(cat <<'EOF'\n{body}\nEOF\n)\"{after}");
    hook_answers(
        "heredoc",
        &[
            &with("Don't stop", " && git push --force origin"),
            &with("Fix :( in parser", "\ngit push --force origin"),
            &with("say \"hi", " && echo x > .env"),
        ],
        &[
            &with("Don't stop", ""),
            &with("Don't stop", " && git push"),
            // What the message says is not a command.
            &with("Don't run\nnpm install", " && git push"),
        ],
    );
}

#[test]
fn a_comment_in_a_substitution_hides_no_command_after_it() {
    let version = |after: &str| format!("V=\"$(\n  # same form as cat <<EOF below, don't change\n  cat VERSION\n)\"\n{after}");
    hook_answers(
        "comment",
        &[
            &version("git push --force origin\ncat > notes.md <<EOF\n$V\nEOF"),
            &version("cat > .env <<EOF\n$V\nEOF"),
            "x=\"$(ls # see <<EOF\n)\" && git push --force origin\ncat <<EOF\nhi\nEOF",
            "files=(\n  a.txt # written with cat <<EOF\n)\ngit push --force origin\ncat > notes.md <<EOF\nx\nEOF",
        ],
        &[&version("git push\ncat > notes.md <<EOF\n$V\nEOF"), "x=\"$(ls # npm install\n)\" && git push"],
    );
}

#[test]
fn a_windows_shell_started_the_short_way_hides_no_command() {
    hook_answers(
        "windows-shells",
        &[
            "powershell -Exec Bypass -Command \"npm i\"",
            "pwsh -NoP -ex bypass -c 'npm i'",
            "powershell -NoProfile npm i",
            "cmd //c npm i",
        ],
        &["powershell -Exec Bypass -Command \"pnpm i\"", "pwsh -Exec Bypass -File npm.ps1", "powershell ./build.ps1 npm", "cmd //c pnpm i"],
    );
}

#[test]
fn an_option_written_the_short_way_does_not_lose_the_file_a_command_writes() {
    hook_answers(
        "write-options",
        &[
            "install -oroot -m600 tmpl .env",
            "install -odaemon tmpl .env",
            "cp -S.bat tmpl .env",
            "git restore -sdocs .env",
            "wget --output-doc=.env https://x/y",
            "sed --in-pl s/a/b/ .env",
            "sed -i --expr=s/a/b/ .env",
            "\"[[\" > .env",
        ],
        &["install -oroot .env out", "cp -S.bat .env out", "git restore -s.env docs", "sed --expr=s/a/b/ .env", "[[ a > .env ]]"],
    );
}

#[test]
fn a_command_that_makes_an_array_or_starts_a_group_is_seen() {
    hook_answers(
        "array-and-group",
        &[
            "files=( $(git push --force origin) )",
            "files+=(a \"$(npm i)\" `ls`)",
            "files=(\n  a.txt # it's one\n  $(echo x > .env)\n)",
            "x=$((git push --force origin); ls)",
            "echo \"$((npm i) | cat)\"",
            "cat <<EOF\n$((npm i); ls)\nEOF",
        ],
        &[
            "files=( $(git ls-files) )",
            "files=(npm install)",
            "x=$(( (a+b) * 2 )); echo $(((x + 1) << 2))",
            "n=$((npm + i)) && git push",
        ],
    );
}

#[test]
fn a_long_option_cut_short_hides_no_command_and_no_file() {
    hook_answers(
        "short-long-options",
        &[
            "timeout --kill 1 5 npm i",
            "nice --adj 5 git push --force origin",
            "stdbuf --out L npm i",
            "ls | xargs --eof npm i",
            "ls | xargs --max-lines npm i",
            "ls | xargs --max-l timeout --kill 1 5 npm i",
            "su --comm 'npm i' me",
            "cp --target-dir=. a/.env",
            "install --own root --mo 600 tmpl .env",
            "install --context tmpl .env",
            "install --strip tmpl .env",
            "rm --recurs .env",
        ],
        &["timeout --kill 1 5 pnpm i", "ls | xargs --eof pnpm i", "cp --target-dir=out .env", "install --mo 600 .env out", "rm --recurs out"],
    );
}

#[test]
fn a_directory_removed_or_copied_over_with_a_long_option_cut_short_is_one() {
    let repo = TestRepo::new("v071-shell", "trees");
    repo.write(
        "AGENTS.md",
        "# Rules\n\n## no-migrations\n\n```rule\nwhen: write\nlevel: enforce\ndeny: migrations/**\nok: src/a.ts\nbad: migrations/001.sql\n```\n",
    );
    repo.write("migrations/001.sql", "x\n");
    repo.commit("init");
    for line in ["rm --recurs migrations", "rm --recurs --forc migrations", "cp --recurs new migrations", "cp --target-dir=migrations a", "mv --targ migrations a"] {
        assert!(is_deny(&repo.pre_bash(line, "toolu_1")), "let through: {line}");
    }
    for line in ["rm --recurs dist", "cp --target-dir=dist migrations/001.sql"] {
        assert!(!is_deny(&repo.pre_bash(line, "toolu_1")), "denied: {line}");
    }
}
