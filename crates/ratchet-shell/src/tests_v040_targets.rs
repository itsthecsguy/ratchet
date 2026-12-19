//! What a command writes or reads: the fixes of 0.4.0 to the paths the
//! lexer takes from a command's words.

use super::*;

fn targets(line: &str) -> Vec<String> {
    parse(line)[0].write_targets.clone()
}

fn trees(line: &str) -> Vec<String> {
    parse(line)[0].write_trees.clone()
}

/// `n` distinct file names.
fn names(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}{i}.o")).collect()
}

#[test]
fn every_write_target_of_a_command_is_kept_past_the_sixty_fourth() {
    let many = names("build/f", 64).join(" ");
    for (line, protected) in [
        (format!("rm -f {many} .env"), ".env"),
        (format!("rm -rf {many} db"), "db"),
        (format!("touch {many} .env"), ".env"),
        (format!("git rm -q {many} AGENTS.md"), "AGENTS.md"),
        (format!("unlink {many} .env"), ".env"),
    ] {
        let lexed = lex(&line);
        assert!(!lexed.is_opaque(), "{line}");
        let t = &lexed.commands[0].write_targets;
        assert_eq!(t.len(), 65, "{line}");
        assert_eq!(t.last().map(String::as_str), Some(protected), "{line}");
    }
    assert_eq!(trees(&format!("rm -rf {many} db")).len(), 65);
    // `tee` and redirects.
    let cmds = parse(&format!("echo x | tee {many} .env"));
    assert!(find_cmd(&cmds, "tee").write_targets.iter().any(|t| t == ".env"));
    let redirects: String = names("o", 64).iter().map(|o| format!(" > {o}")).collect();
    let t = targets(&format!("echo x{redirects} > .env"));
    assert_eq!((t.len(), t.last().map(String::as_str)), (65, Some(".env")));
    // A group's redirects: past the targets that are resolved through
    // symlinks, they go on a command of their own, where they are.
    for line in [format!("{{ echo x; }}{redirects} > .env"), format!("{{ rm -f {many}; }} > .env")] {
        let cmds = parse(&line);
        let holder = cmds.iter().position(|c| c.write_targets.iter().any(|t| t == ".env")).expect(&line);
        assert!(holder > 0, "{line}: {cmds:?}");
        assert!(cmds[holder].write_targets.iter().position(|t| t == ".env") < Some(RESOLVED_TARGETS), "{line}");
    }
    let cmds = parse("{ echo x; } > a > b");
    assert_eq!((cmds.len(), cmds[0].write_targets.clone()), (1, vec!["a".to_owned(), "b".to_owned()]));
    // `mv` into a directory names the sources and what they become.
    let t = targets(&format!("mv {many} db/migrations/"));
    assert!(t.iter().any(|t| t == "db/migrations/f63.o"), "{t:?}");
    assert!(t.iter().any(|t| t == "db/migrations/"));
}

#[test]
fn every_input_redirect_of_a_command_is_kept_past_the_sixty_fourth() {
    let inputs: String = names("in", 64).iter().map(|f| format!(" < {f}")).collect();
    let cmds = parse(&format!("cat{inputs} < .env"));
    assert_eq!(cmds[0].input_files.len(), 65);
    assert_eq!(cmds[0].input_files.last().map(String::as_str), Some(".env"));
}

#[test]
fn a_path_named_through_a_variable_is_kept_past_the_sixty_fourth_target() {
    // Judged as typed, and the line is opaque: past the targets resolved
    // through symlinks, as 0.3.0 made it when such a path did not fit.
    let many = names("f", 64).join(" ");
    for line in [
        format!("F=.env; rm -f {many} \"$F\""),
        format!("for f in .env a; do rm -f {many} \"$f\"; done"),
        format!("F=.env; rm -f {} \"$F\"", names("f", 63).join(" ")),
    ] {
        let lexed = lex(&line);
        assert!(lexed.opaque.contains(&Opaque::CarryLimit), "{line}: {:?}", lexed.opaque);
        assert!(lexed.commands.iter().any(|c| c.write_targets.iter().any(|t| t == ".env")), "{line}");
    }
    // Within them, as before; and a group's redirect that does not fit
    // goes on a command of its own.
    let lexed = lex(&format!("F=.env; rm -f {} \"$F\"", names("f", 62).join(" ")));
    assert!(lexed.opaque.is_empty(), "{:?}", lexed.opaque);
    assert!(find_cmd(&lexed.commands, "rm").write_targets.iter().any(|t| t == ".env"));
    let redirects: String = names("o", 63).iter().map(|o| format!(" > {o}")).collect();
    let lexed = lex(&format!("F=.env; {{ echo; }}{redirects} > \"$F\""));
    assert!(lexed.opaque.is_empty(), "{:?}", lexed.opaque);
    assert!(lexed.commands.iter().any(|c| c.write_targets == [".env"]), "{:?}", lexed.commands);
}

#[test]
fn a_long_list_of_targets_has_no_repeats_and_keeps_its_order() {
    let mut words = names("a", 100);
    words.extend(["a5.o", "a99.o", "a0.o", "z"].map(str::to_owned));
    let t = targets(&format!("rm -rf {}", words.join(" ")));
    let mut want = names("a", 100);
    want.push("z".to_owned());
    assert_eq!(t, want);
    assert_eq!(trees(&format!("rm -rf {}", words.join(" "))), want);
    // A short list is as before.
    assert_eq!(targets("rm a b a c b"), ["a", "b", "c"]);
}

#[test]
fn a_line_of_the_longest_length_keeps_its_last_target() {
    let mut line = String::from("rm -f");
    let mut i = 0;
    while line.len() < MAX_COMMAND_BYTES - 16 {
        line.push_str(&format!(" f{i}"));
        i += 1;
    }
    line.push_str(" .env");
    assert!(line.len() <= MAX_COMMAND_BYTES);
    let lexed = lex(&line);
    assert!(!lexed.is_opaque());
    let t = &lexed.commands[0].write_targets;
    assert_eq!(t.len(), i + 1);
    assert_eq!(t.last().map(String::as_str), Some(".env"));
}

fn find_cmd<'a>(cmds: &'a [SimpleCommand], program: &str) -> &'a SimpleCommand {
    cmds.iter().find(|c| c.program == program).unwrap_or_else(|| panic!("no {program} in {cmds:?}"))
}

#[test]
fn perl_and_ruby_in_place_edits_are_followed_through_l_and_0_in_a_cluster() {
    let none: [&str; 0] = [];
    for line in [
        "perl -i -lpe 's/a/b/' .env",
        "perl -pi -le 's/a/b/' .env",
        "perl -lpi -e 's/a/b/' .env",
        "perl -pli -e 's/a/b/' .env",
        "perl -0pi -e 's/a/b/' .env",
        "perl -00pi -e 's/a/b/' .env",
        "perl -0777 -pi -e 's/a/b/' .env",
        "perl -0777pi -e 's/a/b/' .env",
        "perl -l012pi -e 's/a/b/' .env",
        "perl -0x1Fpi -e 's/a/b/' .env",
        "perl -i -nle 'print s/a/b/r' .env",
        "perl -i.orig -0777 -pe 's/a/b/' .env",
        "ruby -i -lpe '$_.sub!(\"a\", \"b\")' .env",
        "ruby -0pi -e 'x' .env",
    ] {
        assert_eq!(targets(line), [".env"], "{line}");
    }
    // No `-i`: the file is read, not written.
    for line in ["perl -le 'print 1' .env", "perl -0e 'x' f", "perl -lne 'print' .env", "perl -0777 -ne 'print' .env"] {
        assert_eq!(targets(line), none, "{line}");
    }
    // A value of `-l` or `-0` is digits only: `-l` then `-i` with no code is no edit.
    assert_eq!(targets("perl -l -i script.pl .env"), none);
}

#[test]
fn git_checkout_ours_or_theirs_writes_every_path_it_names() {
    let none: [&str; 0] = [];
    assert_eq!(targets("git checkout --theirs migrations/001.sql"), ["migrations/001.sql"]);
    assert_eq!(targets("git checkout --ours migrations/001.sql"), ["migrations/001.sql"]);
    assert_eq!(targets("git checkout --theirs migrations/001.sql .env"), ["migrations/001.sql", ".env"]);
    assert_eq!(targets("git checkout -3 pnpm-lock.yaml"), ["pnpm-lock.yaml"]);
    assert_eq!(targets("git checkout -2 a b"), ["a", "b"]);
    assert_eq!(targets("git -C db checkout --theirs migrations/001.sql"), ["db/migrations/001.sql"]);
    assert_eq!(targets("git checkout --theirs -- .env"), [".env"]);
    // Without them, one operand is still a branch or a file, and the
    // first of several is a commit.
    assert_eq!(targets("git checkout docs/update"), none);
    assert_eq!(targets("git checkout main a.txt"), ["a.txt"]);
    assert_eq!(targets("git checkout -m a.txt"), none);
    assert_eq!(targets("git checkout --theirs ."), none);
}

#[test]
fn ln_and_install_into_an_existing_directory_write_the_file_they_make_there() {
    let expanded = |line: &str| {
        let mut cmds = parse(line);
        expand_copy_move_dir_targets(&mut cmds, |d| d == "migrations" || d == "web/public");
        cmds[0].write_targets.clone()
    };
    assert_eq!(expanded("install new/001.sql migrations"), ["migrations", "migrations/001.sql"]);
    assert_eq!(expanded("install -m 644 /tmp/new/002.sql migrations"), ["migrations", "migrations/002.sql"]);
    assert_eq!(expanded("install -o root -g wheel --mode=0644 x.sql migrations"), ["migrations", "migrations/x.sql"]);
    assert_eq!(expanded("ln -s ../002.sql migrations"), ["migrations", "migrations/002.sql"]);
    assert_eq!(expanded("ln -sf /tmp/new/001.sql migrations"), ["migrations", "migrations/001.sql"]);
    assert_eq!(expanded("ln /tmp/new/001.sql migrations"), ["migrations", "migrations/001.sql"]);
    // From where the command runs.
    let mut cmds = parse("cd web && ln -s ../logo.png public");
    expand_copy_move_dir_targets(&mut cmds, |d| d == "web/public");
    assert_eq!(find_cmd(&cmds, "ln").write_targets, ["public", "public/logo.png"]);
    // Not a directory on disk, `-T`, `install -d`, and ln's one operand:
    // as before.
    assert_eq!(expanded("install x.sql src/x.sql"), ["src/x.sql"]);
    assert_eq!(expanded("ln -sT ../x.sql migrations"), ["migrations"]);
    assert_eq!(expanded("install -T x.sql migrations"), ["migrations"]);
    assert!(copy_move_pairs(&parse("install -d out migrations")[0]).is_empty());
    assert!(copy_move_pairs(&parse("ln -s ../shared/config.json")[0]).is_empty());
    assert_eq!(copy_move_pairs(&parse("ln -s ../x.sql migrations")[0]), [("migrations", "../x.sql")]);
    assert_eq!(copy_move_pairs(&parse("install -m 644 x.sql migrations")[0]), [("migrations", "x.sql")]);
    // cp and mv are as they were.
    assert_eq!(expanded("cp -T x.sql migrations"), ["migrations", "migrations/x.sql"]);
}

#[test]
fn find_that_removes_from_where_it_runs_writes_that_directory() {
    let none: [&str; 0] = [];
    assert_eq!(trees("find . -type f -delete"), ["."]);
    assert_eq!(trees("find . -mindepth 1 -delete"), ["."]);
    assert_eq!(trees("find -type f -delete"), ["."]);
    assert_eq!(trees("find -L -delete"), ["."]);
    assert_eq!(trees("find .. -exec rm {} +"), [".."]);
    let cmds = parse("cd migrations && find . -type f -delete");
    let f = find_cmd(&cmds, "find");
    assert_eq!((f.write_trees.clone(), f.dirs.clone()), (vec![".".to_owned()], vec!["migrations".to_owned()]));
    // Narrowed, or removing nothing: as before.
    assert_eq!(trees("find . -name '*.pyc' -delete"), none);
    assert_eq!(trees("find -name '*.pyc' -delete"), none);
    assert_eq!(trees("find . -type f"), none);
    assert_eq!(trees("find"), none);
}

#[test]
fn git_restore_staged_without_worktree_writes_no_file() {
    let none: [&str; 0] = [];
    for line in [
        "git restore --staged .env",
        "git restore -S .env",
        "git restore --staged migrations/001.sql src/a.ts",
        "git restore -qS .env",
        "git restore --staged --source HEAD~1 .env",
        "git restore -s HEAD -S .env",
        "git restore --staged --no-worktree .env",
        "git restore --worktree --staged --no-worktree .env",
        "git -C db restore --staged migrations/001.sql",
        "git restore --staged -- .env",
    ] {
        assert_eq!(targets(line), none, "{line}");
    }
    // The files are written with `--worktree` too, with neither, or when
    // `--staged` is taken back.
    for line in [
        "git restore .env",
        "git restore -SW .env",
        "git restore -WS .env",
        "git restore --staged --worktree .env",
        "git restore -S -W .env",
        "git restore --staged --work .env",
        "git restore --staged --no-staged .env",
        "git restore --staged --no-sta .env",
        "git restore -W .env",
        "git restore --source HEAD .env",
        // A value is not an option: `-sS` restores from a tree named `S`.
        "git restore -sS .env",
        "git restore -s -S .env",
        "git restore --source -S .env",
        "git restore --sou -S .env",
        // An abbreviation of `--staged` is not taken for it.
        "git restore --stag .env",
    ] {
        assert_eq!(targets(line), [".env"], "{line}");
    }
}

#[test]
fn git_rm_cached_writes_no_file() {
    let none: [&str; 0] = [];
    for line in [
        "git rm --cached .env",
        "git rm -r --cached db/migrations",
        "git rm --cached -r -q db/migrations .env",
        "git -C db rm --cached migrations/001.sql",
        "git rm --cached -- .env",
    ] {
        assert_eq!(targets(line), none, "{line}");
    }
    // The files go too.
    for line in ["git rm .env", "git rm -f .env", "git rm --cached --no-cached .env", "git rm --cach .env", "git rm -- --cached .env"] {
        assert!(targets(line).iter().any(|t| t == ".env"), "{line}");
    }
    assert_eq!(targets("git clean -f --cached .env"), [".env"]);
}

#[test]
fn wget_spider_saves_nothing_unless_it_recurses() {
    let none: [&str; 0] = [];
    for line in [
        "wget --spider https://x/.env",
        "wget -q --spider https://x/.env",
        "wget --spider -P migrations https://x/001.sql",
        "wget --spider -nv https://x/a.tgz https://x/b.tgz",
        "wget --spider --tries 3 https://x/.env",
    ] {
        assert_eq!(targets(line), none, "{line}");
    }
    assert_eq!(targets("wget https://x/.env"), [".env"]);
    for line in [
        "wget --spider -r https://x/.env",
        "wget -r --spider https://x/.env",
        "wget --spider -qr https://x/.env",
        "wget --spider --recursive https://x/.env",
        "wget --spider --recur https://x/.env",
        "wget --spider -m https://x/.env",
        "wget --spider --mirror https://x/.env",
        "wget --spider -e recursive=on https://x/.env",
        "wget --spider --no-spider https://x/.env",
        "wget --spider --execute=recursive=on https://x/.env",
        // An abbreviation of `--spider` is not taken for it.
        "wget --spid https://x/.env",
    ] {
        assert_eq!(targets(line), [".env"], "{line}");
    }
    // A file named with `-O` is written either way.
    assert_eq!(targets("wget --spider -O out.html https://x/.env"), ["out.html"]);
    // curl has no such option.
    assert_eq!(targets("curl --spider -O https://x/.env"), [".env"]);
}

#[test]
fn a_path_through_a_link_made_earlier_on_the_line_makes_it_opaque() {
    let new_link = |line: &str| lex(line).opaque.contains(&Opaque::NewLink);
    for line in [
        "ln -s .env alias && echo x > alias",
        "ln -s .env alias && cat alias",
        "ln -s .env alias; grep KEY ./alias",
        "ln -s .env alias && sed -i s/a/b/ alias",
        "ln -s migrations m && rm m/001.sql",
        "ln -s migrations m && touch m/x",
        "ln -s migrations m; cd m && rm 001.sql",
        "ln -sf ../.env sub/alias && cat < sub/alias",
        "ln .env hard && echo x >> hard",
        "cp -s .env alias && cat alias",
        "cp -l .env alias && echo x > alias",
        "ln -s ../shared/config.json && echo x > config.json",
        "ln -s .env a .env.b links/ && cat links/a",
        "ln -s -t links .env && cat links/.env",
        "cd sub && ln -s ../.env alias && cat alias",
        "ln -s .env alias && bash -c 'cat alias'",
    ] {
        assert!(new_link(line), "{line}");
    }
    for line in [
        "ln -s .env alias",
        "ln -sf ../shared/config.json config.json && echo done",
        "ln -s .env alias && ls -la alias",
        "ln -s .env alias && cat other",
        "cat alias && ln -s .env alias",
        "ln -s migrations m && cd m",
        "cp .env copy && cat copy",
        "ln -s .env alias && cat aliased",
        "cd sub && ln -s ../.env alias; cd .. && cat alias.txt",
    ] {
        assert!(!new_link(line), "{line}");
    }
}
