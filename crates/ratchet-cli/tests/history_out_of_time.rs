//! `init` and `setup` read git history for five seconds. Where that is not
//! enough they say how far they got, instead of a count that reads as if
//! there were no more history.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::TestRepo;

#[test]
fn init_and_setup_say_that_they_did_not_read_the_history_to_its_end() {
    let repo = TestRepo::new("history", "out-of-time");
    repo.write("AGENTS.md", "# Rules\n\n- Use pnpm, never npm or yarn.\n- Never use `@ts-ignore`.\n");
    repo.write("package.json", "{ \"scripts\": { \"test\": \"vitest\" } }\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.commit("root");
    repo.write("yarn.lock", "# yarn\n");
    repo.commit("a second lockfile");

    // `git log` gives one commit and the start of the next, and then takes
    // longer than there is. Everything else is git as it is.
    let path = std::env::var("PATH").unwrap_or_default();
    let real_git = std::env::split_paths(&path).map(|d| d.join("git")).find(|p| p.is_file()).expect("git on PATH");
    let bin = repo.base.join("slow-git-bin");
    fs::create_dir_all(&bin).unwrap();
    let shim = format!(
        "#!/bin/sh\ncase \" $* \" in *' log '*) '{git}' \"$@\"; echo RATCHET_COMMIT_HDR:1234567; exec sleep 60;; esac\nexec '{git}' \"$@\"\n",
        git = real_git.display()
    );
    fs::write(bin.join("git"), shim).unwrap();
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
    let slow_path = format!("{}:{path}", bin.display());

    let run = |args: &[&str], path: &str| {
        let mut cmd = repo.cmd(args);
        cmd.env("PATH", path).env("HOME", &repo.base).stdout(std::process::Stdio::piped()).spawn().unwrap()
    };
    let slow = [run(&["init", "--dry-run"], &slow_path), run(&["setup", "--dry-run"], &slow_path)];
    for (child, hits) in slow.into_iter().zip(["Backtest: 1 historical hit across 1 commit ", "1 historical hit across 1 commit "]) {
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert!(text.contains(hits), "{text}");
        assert!(text.contains("Note: stopped after 1 commit: reading the history took longer than 5 seconds."), "{text}");
    }
    let out = run(&["init", "--dry-run"], &path).wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("across 1 commit ") && !text.contains("stopped after"), "{text}");
}
