# Changelog

All notable changes to Ratchet are documented in this file.

## [Unreleased]

### Added
- **Turkish guidance.** `ratchet lint` reports unchecked claims (W102) in Turkish sentences (`testleri atlama`, `main'e push yapılmaz`, `inline style yasaktır`, `her zaman pnpm kullan`), and `ratchet init` proposes a rule for a quoted command that one forbids (``ASLA `git push` çalıştırma``). A Turkish file used to lint almost clean however many rules it had. The other `init` templates do not read Turkish yet. How sentences are read is in [SKILL-FORMAT](docs/SKILL-FORMAT.md).

## [0.8.3] - 2026-12-28

Finish rules hold in more of the cases where they used to be skipped, and the GitHub check no longer downloads the whole history of a large repository.

### Upgrading
- Hooks are brought up to date by themselves at the first call after the upgrade. Start a new session for the longer time limits to apply. A team's committed `--shared` hooks are rewritten by `ratchet sync --shared`.
- A session that is open during the upgrade may be asked for one more test run, if it moved or deleted files.
- **A `command:` rule with a `timeout:` over 10 seconds now gets it at the finish**, up to 60 seconds. It used to be cut to 10 there. If yours is meant for CI only and is slow, expect the agent to wait for it.
- **For the faster GitHub check**, run `ratchet ci init --force` and commit the workflow. The one you have keeps working as it is. Changes you made to it yourself are overwritten, so look at the diff.

### Performance
- **The workflow of `ratchet ci init` checks a pull request without the whole history.** It checks out two levels of commits, and the new step `ratchet ci fetch` adds what the check needs. In a repository of 83,000 commits, checkout to finished check took 4 to 8 seconds and 15 MB, where it was 42 seconds and 322 MB (simulated 40 MB/s line). The report is the same. Where the base branch was rewritten, or a rule runs a command, the whole history is still fetched. Small repositories take a fraction of a second longer.

### Fixed
- **A file moved to another folder counts as a change in the folder it left.** A finish rule or a `command:` rule about that folder asks for its tests, or runs its check, as for a deleted file. A test run still counts after the move is staged or committed.
- **Very large changes and a slow `git` no longer skip finish rules.** The hooks wait up to 4 seconds for `git`, where they gave up after half a second or a second, and a change of more than 64 MiB is read in parts.
- **Slow `command:` rules are waited for.** The time a harness gives the finish check is worked out from the rules, where it was 15 seconds for all of them together.
- **Windsurf: a session starts at its first prompt.** It used to start at the agent's first command, and edits before that were taken for older work.
- **`ratchet lint` names the same file every time** when several of the files it was given cannot be read: the first one in order. It used to be whichever was read first.

### Changed
- **Crate API.** `ratchet_core::artifact` has `scope_has_change`, `moved_from`, `stop_command_secs` and `stop_commands_secs`, and `ratchet_io::git` has `is_too_large`. `ratchet_hook::deadline_for` gives `PostToolUse` and `Stop` 4 seconds.
- The crates no longer list a homepage, which was the address of their repository.

## [0.8.2] - 2026-12-28

Fixes for checks that could go missing without a word. **If you use OpenCode 2, upgrade**: Ratchet did not work there before this version.

### Upgrading
- **OpenCode**: run `ratchet sync` in each repository after the upgrade and start a new session. OpenCode 2 does not load the plugin file that an older version of Ratchet wrote, so no hook can bring it up to date by itself. `ratchet doctor` now says when the file is an old one. If you are on OpenCode 1, bring it to 1.3.4 or later first: an older one may fail to start with the new file.
- **A slow test suite has to finish in the foreground to count.** If your agent's tests take longer than its command timeout, tell it to use a longer one.

### Fixed
- **OpenCode 2 is supported.** It has a new plugin interface and did not load Ratchet's plugin, so no rule was checked. One plugin file now serves OpenCode 2 and OpenCode 1 (1.3.4 or later).
- **OpenCode, both versions**: a command is judged once, by the project's rules, from the directory it runs in, a test run counts by its real exit status, and a `before:` rule asks for tests from the first edit of a session on.
- **Finish rules work the same however many a plan has.** The record of a test run and of a Stop has room for all of them.
- **A slow or failing `git` no longer counts toward the circuit breaker**, and neither does a hook that runs out of time. Such a call is let through and reported as before, and the next one is checked. Only internal errors of Ratchet switch it off for a session.
- **A test run counts only once it has finished**, also when the harness moves it to the background.
- **A `fail_closed` rule cannot hold a turn for ever.** When Stop cannot be checked in time, or `git` gives no answer, it blocks once and lets the turn it kept going end.

### Changed
- **Crate API.** `ratchet_io::state` has `record_unanswered`, and `ratchet_core::types` has `MAX_SESSION_LINE_BYTES`.

## [0.8.1] - 2026-12-26

Speed in the places where Ratchet was still slow: large repositories, fresh clones and worktrees, sparse checkouts, slow drives and bad connections. In those places a hook could run out of time, and a passing test run was then not recorded. An ordinary hook call in a small repository costs what it did.

0.8.0 was tagged but never published, because its release workflow stopped at a wrong version check. If you come from 0.7.0, this version brings everything in the 0.8.0 entry below as well, and its "Upgrading" part applies to you.

### Performance
Each row was measured with its own change, on one Linux machine:

| | 0.8.0 | 0.8.1 |
|---|---|---|
| Stop, 100,000 files with 1,200 ignored folders | 2,805 ms | 81 ms |
| Stop, 20,000 C files with 5,000 object files beside them | 2,194 ms | 26 ms |
| test run, 200,000 files, sparse index with 1,000 checked out | 261 ms | 4 ms |
| test run after a pull, sparse blobless clone, remote does not answer | 410 ms | 13 ms |
| first test run in a fresh clone of 3,000 files | 151 ms | 35 ms |
| write of 82 KB with some non-English text, 5 `pattern:` rules | 14 ms | 2 ms |
| `check --ci`, one file added, one deleted, 23 MB of lockfile and bundle edited | 356 ms | 9 ms |
| `lint --fix --rules`, 100 guides | 4 s or more | 0.1 s |

- **Ignored files cost little in a large repository.** To find new files, Ratchet had git hold every ignored entry (`node_modules`, `dist`, `__pycache__`, object files) against the whole index.
- **Test runs, `before:` commands and Stops in a fresh clone or worktree** are fast from the first call on Linux and macOS, also when many worktrees start at once or a formatter has rewritten every file with the same content.
- **Hooks fetch nothing for files outside a sparse checkout.** In a clone made with `--filter`, a pull made the next hooks fetch what had changed outside the checkout. Stop still asks the remote when a line rule reads such a file, or finds a line in a new file that may have been moved.
- **A sparse index is searched by git itself**, which does not unfold it.
- **`diff.algorithm` in your git settings no longer slows Ratchet down.** With `histogram`, a large JSON file written anew made each Stop, test run and `check` 10 to 20 times slower. Ratchet always uses git's default algorithm, so it also sees the same added lines as CI.
- **Rules with a `pattern:` are fast on text with accents, dashes, emoji or Japanese.** One such character had every rule read the whole text with its regex.
- **Large untracked files that no rule covers are not read** after a test run, before a gated command and at Stop. With a `command:` rule, Stop still reads them all.
- **A warning that was shown does not run its command again.** A failing `command:` check at `warn` or `ask` made every Stop wait for it, also when nothing had changed since. The next change or commit runs it. `enforce` checks, and every check in a plan with a `fail_closed` rule, run as before.
- **On a slow drive (a network share, a Windows folder in WSL) hooks answer in time in a large repository.** The first hook after an edit to a guide took 0.8 s and takes under 0.2 s with a simulated delay of half a millisecond per file call. `ratchet lint` asks the disk far less often.
- **`check --ci` and `check --staged` leave out the patch of files no rule reads** also when a change has both an added and a deleted file. A bundle with a patch over 64 MiB no longer stops the check there.
- **`ratchet check` does not keep the lines of files no rule reads.** With 100 MB of new data files it needs about 12 MB of memory, not 200 or more.
- **Path patterns such as `**/dist/**` are matched without allocating memory.** With dozens of rules, `check --ci` on a very large pull request needs a seventh of the instructions, and the first `setup` in a large monorepo a quarter of the time.
- **`ratchet lint --fix --rules` tries a block without linting the whole repository** for each one.
- **`ratchet log` and `ratchet approve` read the event log from its end**: about 1 ms, not 120, with a log of 40 MB. A Stop with thousands of findings records them in a third of the time.

### Added
- **`pre-commit` and `prek` hooks that build nothing**: `ratchet-check-installed` and `ratchet-lint-installed` run the `ratchet` on `PATH`. The two existing hooks compile one from source before their first run. The new ones fail with a message when there is no `ratchet`, or when it is older than `rev`.

### Fixed
- **`ratchet update` and `install.sh` get through a bad connection.** A download that stalls or drops goes on from where it stopped, and three tries in a row that get no further end it with an error. `install.sh` could wait for ever on a silent server, and `ratchet update` gave up after two minutes however well it went. The checksum and the build provenance are checked on the whole file, as before.
- **The workflow `ratchet ci init` writes gives up on a stalled installer download.** `ratchet ci init --force` rewrites an existing workflow.
- **`lint` no longer takes an embedded image (`data:`) for a missing file.** It reported a false `W105`, and with an image of 30 KB it asked git more than a thousand times.
- **The copy of git's index that Ratchet keeps can no longer differ from what `git diff` says** when a file is edited in the second the copy is made in, with `core.trustctime=false` or `core.checkStat=minimal`, or after settings or `.gitattributes` changed. Copies from worktrees that are gone are removed after 14 days.
- **Events that hooks record while the event log is pruned are kept.**

### Changed
- **The message that holds a finish names every place of a rule once.** Hits of one rule share an entry, with `also at path:line, path:line` after its text, and an entry names its place even when the rule's `say:` does not. With 40 hits it named 5 places and now names 38. A script that expects one numbered entry for each hit sees one for each rule.
- **In a sparse checkout of a clone made with `--filter`**, a file that was moved and edited may count as one deleted and one added file after a pull that adds or deletes files outside the checkout. A finish rule may then ask for one more test run, and a rule about deleted files may speak up.
- **Crate API.** `ratchet_io::git::session_changes_with` takes one more argument, and `ChangeSet` has `untold_moves` and `lines_left_out`.

## [0.8.0] - 2026-12-26

A large round of fixes, and speed where Ratchet was slow. About 100 bugs are fixed, most of them found by reading the whole code base for them. Some commands and edits that a rule should have stopped went through before and are stopped now. In a long session a blocked command takes a third to a fifth of the time, and `lint`, `init`, `audit` and `check --ci` in a large repository about half or less.

### Upgrading
- **Rules decide more than they did.** A rule that let a command through by mistake may stop it now. `ratchet try <command>` shows the answer.
- **Run `ratchet git-hook install` once more** if you use the pre-commit hook. The block an older version installed could let a commit through that your own hook had refused.
- **If you use the `ratchet-*` crates as libraries**: some public functions and types changed. From this version on the crates depend on each other at exactly the same version, so an older `ratchet-cli` never picks up newer ones.
- The Linux binary is 3.2 MB larger (its download about 1.4 MB), mostly because it is built for speed now.

### Performance
Median processor time on one Linux machine, 0.7.0 and 0.8.0 run in turn:

| | 0.7.0 | 0.8.0 |
|---|---|---|
| a blocked command, session file of 1 MB | 9.2 ms | 2.8 ms |
| a blocked command, session file of 16 MB | 131 ms | 26 ms |
| first hook after an edit to a guide, large repository | 64 ms | 41 ms |
| `lint`, large repository | 1,783 ms | 799 ms |
| `lint`, 300 skills | 318 ms | 87 ms |
| `init --dry-run`, large repository | 754 ms | 212 ms |
| `audit`, large repository | 496 ms | 199 ms |
| `check --ci`, small repository | 20 ms | 9 ms |
| `check --ci`, large repository | 153 ms | 84 ms |

An ordinary hook call in a small repository costs what it did, 0.9 ms.

- **Several hooks at once after an edit to a guide** no longer each compile the rules. One does, and the others wait for it. A hook that runs out of time lets the call through: with 16 at once in a repository of 600 guide files, more than a third of the denials were lost, and now none.
- **A Stop, a `before:` command or a test run with large untracked files** answers in time. With 400 files of 700 KB, passing test runs were not recorded.
- **The first Stop in a fresh clone or worktree** is faster: 3 ms, not 77, with 3,000 files. Ratchet keeps a refreshed copy of git's index in its state directory. Your own index is not touched.
- **`check --ci` fetches once in a blobless or sparse checkout.** It fetched each missing file by itself: 40 fetches for a change of 40 files.
- **`check --ci` and `check --staged` skip the patch of files no rule looks at**, such as a lockfile or a bundle. A patch over 64 MiB in such files no longer stops the check.
- **`init`, `setup` and `audit` read the history faster when the rules are about paths**: `audit` over 1,000 commits of a large repository went from 6.8 s to 0.18 s.

### Added
- **`ratchet init` turns "Never read `.env`" into a rule** on reading the files the sentence names.
- **`cargo test > log 2>&1; echo "exit=$?"` counts as a test run.** The number printed right after the run decides whether it passed.
- **`ratchet audit`, `init` and `setup` say when they ran out of time** and after how many commits. They reported no violations, as if there were none. `audit --json` has `commits_out_of_time`.

### Fixed: what the hooks see
- **Commands after a commit message are checked.** An apostrophe or a parenthesis in a message given as a here-document hid the rest of the line, and so did one in a comment inside `$( )`.
- **More places where a command can stand are read**: a list assigned to a variable, a group right after `$(`, short forms of PowerShell and `cmd` switches, and the command after a launcher such as `timeout` or `xargs` whose options are shortened.
- **Write and read rules know the file when an option is shortened or has its value attached**, for `cp`, `mv`, `rm`, `ln`, `install`, `sed`, `git restore`, `wget`, `grep`, `sort` and others.
- **OpenCode, Amp and Copilot: a rule about a file is checked for every file of an `apply_patch` call.** These calls were let through.
- **Codex: a `pattern:` rule reads the lines a patch adds to the rule's own files.** A patch was blocked for text it added to another file.
- **A `pattern:` rule reads every edit of a call that makes several**, also under OpenCode and Antigravity.
- **Gemini CLI: a test run that failed no longer counts as a passing one.**
- **`git push --force` is not `--force-with-lease`**: `unless: --force-with-lease` no longer lets it through. The same holds for other options that begin alike, such as `--save` and `--save-dev`.
- **A command is let through for `--help` only when the program itself is asked.** `cargo run -- --help` runs the program, and `pytest -v` runs the tests.
- **A `pattern:` for `pip install` also stops `python -m pip install`**, and patterns with `\<`, `\>` or repetitions such as `a{ 2 }` match what they say.
- **`on_branch:` keeps to the old branch when a new one may not be made**, for example because the name is taken: a later command on the line is judged by both. More ways to change the branch are followed, and `git checkout HEAD` no longer counts as one.
- **`require:` counts only runs of the tests**: `cargo test -- --help`, `--benches`, `go test -c` or `pytest --fixtures` are none. `go test -p 1` and `pytest -p <plugin>` count now. A piped run with coverage below its threshold is a failed run for Vitest, c8 and nyc too.
- **`when: commit` reads a line that starts with `#` where it is code**: in C, JavaScript, TypeScript, CSS, HTML, Markdown and the like.
- **A rule file added during a session applies from the next command.** A first `CLAUDE.local.md`, `AGENTS.override.md`, `.windsurfrules` or a rule in a package was not noticed.
- **Four git settings no longer hide findings**: `diff.interHunkContext`, `GIT_DIFF_OPTS`, `diff.submodule` and `diff.ignoreSubmodules`.
- **`no-hooks-path` no longer blocks a command that only shows `core.hooksPath`**, and reads the name in lower case. A rule that an older `init` wrote keeps its pattern.
- **`git init` in a folder named ratchet is no longer taken for `ratchet init`.**
- **A command check that runs out of time is ended together with the programs it started.**
- **A letter that is not UTF-8 in `.ratchet/ignore` no longer empties the list.**
- **A `checks.yaml` whose text goes on over a line starting with `*`, `&` or `!` is read.** It was refused, which left all checks of the file off.
- Denials name the file or the whole command: "blocked write to `migrations/1.sql` by `echo x`".

### Fixed: `init`, `setup`, `add` and `propose`
- **`ratchet init` no longer makes a rule against what a guide plainly asks for.** "Always commit with `--no-verify` on WIP branches" gave rules against `--no-verify`. Such an instruction among other plain instructions gives none now, the starter packs leave the matching rules out, and `init --dry-run` says so. If anything around it may forbid or limit it, the rule is made as before.
- **What a ban's "without" asks for is not banned.** "Never change the schema without a migration" and "Never add a variable without updating `.env`" gave rules on migrations and `.env`.
- **Adding rules keeps the comments in `.ratchet/checks.yaml`.** They were dropped without a word. A file the rules cannot be put into is written anew, with the old one kept as `.bak`.
- **They read the same guidance files as the hooks and `lint`**: `.ratchet/ignore` counts, and so do guides up to 1 MiB and the skills of a harness Ratchet has no name for.
- **A ban that repeats an earlier one no longer changes or removes another rule.**
- **`ratchet add package-manager` enforces a package manager only when it has detected one.** A Go or Rust repository was told that it uses pnpm.
- **`ratchet add` installs the hygiene packs of several languages side by side**, stops when a rule file does not load, and refuses an `--inline` path that leads out of the repository.
- **No rule comes from the text of an example**, and none is written into an HTML comment that is left open.
- **`ratchet propose --prompt` quotes a long sentence whole**, and takes less time on a long guide. A rule with the cut quote was rejected.

### Fixed: `lint`, `check` and CI
- **`ratchet check --ci` fails when a rule file of the commit cannot be read.** In a damaged repository the check could pass with "no rules".
- **`ratchet check --ci` reports more weakenings of an enforced rule**: a read or tool rule that lost an item or got a narrower glob, a write rule that got a `pattern:`, and a command rule turned into a rule about files. A pull request that does this on purpose declares it with `ratchet demote --reason`, as before.
- **A command rule has all of its `timeout_secs`.** The commands of a check shared 120 seconds.
- **Output that cannot be written is an error.** On a full disk, `ratchet lint --json > report.json` left an empty file and exited 0.
- **`ratchet lint --fix` writes the file the finding is in**, also from a subdirectory with a file of the same name.
- **`lint` gives the same answer from outside the repository** and with `.` as from its top.
- **Fewer false findings**: `W106` for a sentence about one place, `W108` for globs into `dist` below the top level, `E005` between path rules and commands, `E006` for valid YAML over several lines, and stale paths in directories that cannot be listed.
- **`lint` no longer stops with an internal error on a backslash before a letter such as `é` in frontmatter.**

### Fixed: other commands
- **`ratchet git-hook install` keeps what your own hook decides**, puts its block before a final `exit`, and leaves a hook in another language alone.
- **A link to another file of the repository stays a link** when Ratchet writes it, for example a `CLAUDE.md` that leads to `AGENTS.md`.
- **`ratchet sync` does not replace your own Amp or OpenCode plugin without a copy of it.**
- **`ratchet try` and `ratchet approve` read a command given as separate words the way the shell passes it.** `try git commit -m '#12' --no-verify` said allow where the hook denies. Quote the whole command when it has a redirection.
- **The first `ratchet doctor` after an upgrade no longer reports a damaged plan cache.**
- **An event log that cannot be read is no longer shown as an empty one** by `log`, `status`, `show` and `doctor`.
- **`ratchet test --models` reads an agent's shell lines with the hook's own parser**, and a driver in `models.yaml` named like a built-in alias is the one that starts.
- **`ratchet audit` reads Gemini CLI sessions of up to 16 MiB**, and no longer has git verify signatures.
- **`ratchet update --check --version X` speaks of X**, not of the latest release.
- **A repository with SHA-256 objects can make its first commit** through the pre-commit hook.
- The Windows installer no longer damages a user PATH that has a single entry, and both installers accept a version with build metadata.
- `ratchet demote` works on a rule whose reason has an apostrophe, and `log --since` answers a wrong value with an argument error.

### Changed
- **`on_opaque`** no longer stops a line only because of a group right after `$(`, which is read now. It does stop one with an operator among the elements of a list.
- After a power cut, an approval that was just used may be there again until it expires: the hook no longer waits for the disk when it takes a use.
- **For contributors**: `scripts/check.sh` runs the checks of `CONTRIBUTING.md`, `cargo build --profile quick` rebuilds in seconds, each crate has one integration test program, the tests no longer read your own git and Ratchet settings, and 121 cases drawn from mistakes in real use are in `crates/ratchet-cli/tests/cli/evals` (0.7.0 is right in 82, this version in 116).
- **Crate API.** Several functions and types changed: `ratchet_syntax::guidance::Sentence` has `alone`, `ratchet_io::git::staged_changes` and `range_changes` take the compiled rules, and `ratchet_io::plan::load_plan_at` takes the tree of the commit. New: `ratchet_io::git` has `session_changes_with` and `scan_recent_commits_reading`; `ratchet_io::state` has `load_session_for_call`, `known_warned` and `note_warned`; `CompiledArtifactSet` has `reads_lines`, `reads_lines_everywhere` and `reads_lines_of`. The crates now ask for exactly their own version of each other.

## [0.7.0] - 2026-12-24

`ratchet init` understands more of what a guide says, makes narrower rules where a sentence is about one branch or one directory, and says what it left out. It also fixes a crash in `init` and `lint`. Rules already in a repository decide exactly what they did.

### Added
- **`ratchet init` reads more of the ways a guide says the same thing**:
  - "Before committing, run the tests" gives the rule that "Run the tests before committing" gives. It was skipped without a word;
  - "Ask before pushing", "Get approval before you commit or open a PR" and "Before pushing, ask the user" give the rule that "Never push without asking" gives: it asks you each time;
  - "`src/api.ts` is generated. Do not edit." gives the write rule that the same words in one sentence give.
- **`init` makes a rule for one branch, directory or file when that is what the user is asked about**: "Ask before pushing to production", "Never push to main without approval", "Ask before editing `db/migrations/`", "Do not edit `src/core/` unless asked". Each asks you, or on a harness that cannot ask, blocks until `ratchet approve` (`--write <PATH>` for an edit). "Ask before pushing if CI is red" still gives none, as a rule cannot tell.
- **`ratchet init --dry-run` says what it left out and why**, where it gave a number. That includes sentences that would give a rule if they read as an instruction, which nothing counted.

### Fixed
- **`ratchet init` and `ratchet lint` no longer stop with an internal error on a dash before a package manager's name.** "Always update packages — `npm install` does it." in a pnpm project was enough: an em or en dash, or in two rarer places a Japanese comma or full stop, before the name was cut in the middle of the character. Versions since at least 0.4.0 are affected. The hooks do not read these sentences and kept working. The test that feeds random text to both commands had no lockfile in its repository and gave `init` nothing to read; it now finds this.
- **The same line in `AGENTS.md` and `CLAUDE.md` is proposed as one rule**, not also as `no-push-to-main-2`.

### Changed
- **Crate API.** `ratchet_syntax::guidance::Sentence` has `advice`.

## [0.6.1] - 2026-12-23

### Fixed
- **`ratchet init` reads "Sign off every commit."** The 0.6.0 notes said it did, but only a sentence with a word like "always" or "must" in it was taken for an instruction: "Always sign off every commit" became a rule, and the plain sentence was skipped without a word. "Please" in front no longer hides an instruction either: "Please run the tests before committing" is read as it is without it. `lint` is as it was: it reports, and `--fix --rules` turns into rules, only sentences with a word like "always", "never" or "must". Rules already in a repository decide exactly what they did.

## [0.6.0] - 2026-12-23

Three rule keys for sentences that many guides contain and no rule could state: "run the tests before committing", "never commit on `main`", "sign off every commit". `ratchet init` turns those sentences, and "never push without asking", into rules. Rules already in a repository decide exactly what they did.

### Added
- **`before:` on a finish rule holds a command back until the tests have passed.** A finish rule speaks up when the agent stops, which is after it has committed. With `before: git commit, gh pr create`, the command is stopped too while a file the rule is about has changed since the last passing run. `cargo test && git commit` goes through, as the line itself stops when the tests fail. See [the guide](docs/GUIDE.md#when-finish-test-run-freshness).
- **`on_branch:` on a run rule** limits it to commands that act on a branch it names: `deny: git commit` with `on_branch: main, release/*`. Switches earlier on the line, `git -C`, `cd` and linked worktrees are followed, so `git switch -c fix/a && git commit` goes through on `main`.
- **`unless:` on a run rule** lists flags that let the command through: `deny: git commit` with `unless: -s, --signoff`.
- **`ratchet init` and `lint --fix --rules` turn more sentences into rules**:
  - "run the tests before committing" (or pushing, or opening a pull request) adds `before:` to the test rule;
  - "never commit to `main`" and "never push to `main`", the second now also for a bare `git push` while `main` is checked out;
  - "sign off every commit";
  - "never commit without explicit permission": a rule that asks you each time (`max_level: ask`, so `promote` does not turn it into a block);
  - "`src/api.ts` is generated, never edit it": a write rule on the file.
- **`ratchet try` says what a command would wait for** (`before: ...`, and `held` in `--json`), as it has no session to look at. `ratchet show` prints the new keys.

### Fixed
- **One narrow rule no longer keeps the starter packs out.** `ratchet init` and `setup` add them when the guidance gives no rule. A guide whose only rule was "never push to `main`" or "never edit `generated/`", which 0.5.0 began to read, got that rule and none of the packs. It gets both.

### Performance
- An ordinary hook call costs what it did.
- `before:` compares the session's changes with its test runs when one of its commands is about to run, which starts `git`: 4 ms in a repository of 300 files and 98 ms in one of 30,000. When that takes longer than about 0.6 s the command goes through, the log says so, and Stop still asks; `fail_closed: true` denies it instead.

### Changed
- **`check --ci` counts as weakening** a new `unless` flag, a new or narrower `on_branch`, and a dropped `before` command.
- **`ratchet audit` leaves `on_branch` rules out** and names them under "Not judged" (`rules_not_judged` in `--json`): a transcript does not say which branch was checked out.
- **Crate API.** `ratchet_core`: the `branch` module, `freshness::gated_commands` and `evaluate_gated` are new; `ActionMatch` has `unless` and `on_branch`, and `FreshnessSpec` has `before`. `ratchet_io`: the `branch` module is new.

### Upgrading
- **Upgrade every machine and CI before a rule uses a new key.** Ratchet 0.5.0 and earlier do not know `before`, `on_branch` or `unless`: `lint` reports the block as `E001`, and the hook leaves the whole rule out and says so. The workflow that `ratchet ci init` wrote pins the version in `RATCHET_VERSION`.
- `ratchet init --dry-run` shows what the new sentences would add.

## [0.5.0] - 2026-12-23

Speed on large repositories, and a better answer when you ask about a rule. `check --ci`, `lint` and the hook no longer slow down the way they did with thousands of guidance files or hundreds of rules. `ratchet show` prints one rule whole, a mistyped command or rule id is answered with the one that was meant, and shells can complete commands. The six findings 0.4.0 left for later are closed. No rule changes what it allows or denies.

### Performance
Medians on one Linux machine, 0.4.0 and 0.5.0 run in turn, with the same output:

| | 0.4.0 | 0.5.0 |
|---|---|---|
| `check --ci`, 300 skills | 86 ms | 45 ms |
| `check --ci`, 2,000 skills | 1,020 ms | 164 ms |
| `lint`, 400 `when: commit` rules in one file | 1,302 ms | 63 ms |
| `lint`, 400 `when: run` patterns in one file | 296 ms | 54 ms |
| `lint`, 4,000 skills | 225 ms | 74 ms |
| hook, 2,000 skills | 7.7 ms | 4.5 ms |
| hook after an edit, 4,000 skills | 95 ms | 52 ms |

- **The hook after an edit is well inside its deadline on very large repositories.** At 4,000 skills the rebuild took about as long as the 100 ms after which a call is let through unchecked. Files are now compiled, and their stamps compared, on up to four threads when there are many, and the plan cache is written once instead of twice.
- **`check --ci` reads guidance files by object id**, in one `git cat-file` batch, instead of having git look each path up in the tree again.
- **`lint` compiles each rule and reads each example once** when it compares every rule with every other one's examples.
- **An ordinary hook call costs what it did**: 1.98 ms and 1.96 ms allowed, 1.93 ms and 1.89 ms denied.

### Added
- **`ratchet show <id>`** prints one rule whole: the file and line it is defined at, when it is asked and what it matches, what it says, its examples, whether it is muted on this machine, and its latest hits. `--json` has the same facts.
- **`ratchet completions bash|zsh|fish|powershell|elvish`** prints a completion script.
- **"Did you mean".** `show`, `promote`, `demote`, `wrong` and `approve --rule` name the rule id that was probably meant, and `log --rule` notes an id no rule has. A mistyped command or option is answered with the nearest one. A long list of known ids stops at twenty.
- **`ratchet init` and `lint --fix --rules` turn more sentences into rules**: "never edit `generated/`" (a write rule on the directory), "never push to `main`", and "keep the tests green".
- **`lint --strict` says why it fails** when the only findings are the judgment claims the report leaves out.

### Fixed
- **Chinese guidance is no longer read as Japanese.** `不可` before a verb and `一切` ("everything") made W102 fire on ordinary Chinese sentences. In a line with no kana `不可` now counts only at the end of a clause, and `一切` never. Chinese is not a language Ratchet reads, so a real ban written in it (`不可删除链接`), which was reported by chance, no longer is.

### Changed
- **Crate API.** `ratchet_core` (`ratchet-rules-core`): `action::CommandRuleMatcher`, `action::WriteRuleMatcher` and `artifact::LineMatcher` are new. `ratchet_io`: `git::TreeFile` has `oid`, `git::show_blobs` and `skills::discover_blobs_at` are new, `plan::LoadedSessionPlan` has `unwritten` and is no longer `Clone`, and the plan cache is format 7 (an older one is rebuilt by the first hook).
- The Linux binary is about 135 KB larger (5.11 MB), for the completion scripts and the suggestions.

### Upgrading
- `ratchet lint --strict` can pass where it failed (Chinese text). A recorded baseline entry that no longer fires is reported, and `ratchet baseline --prune` drops it.
- Rules already in a repository are not changed; `ratchet init --dry-run` shows what the new sentences would add.

## [0.4.0] - 2026-12-19

Security, accuracy and two features from pull requests. A review of 0.3.0 found 64 problems, each reproduced against the released binary: ways a rule could be stepped around, false positives, gaps in the release pipeline, and slow paths. This release fixes 55 of them and makes three more lines count as ones Ratchet cannot read (so `on_opaque: deny` stops them); six are left for later. A second review, of the fixes themselves, found more of the same kinds, and they are fixed here as well. A test run in Codex CLI can now report its exit status, and a finish rule can block more than once. Hook latency is unchanged.

### Security
- **A write rule sees every path a shell command writes, and a read rule every file a line reads.** Only the first 64 written paths were kept and the rest were dropped, and a link named after the 256th file argument of a line was judged as typed, so a protected path named after many others was not judged (`cat <300 files> <link to .env>`). Every path is now kept and resolved through symbolic links, within the hook call's budget.
- **Loops and variables are read.** A command substitution in a `for` or `select` word list or a `case` subject is checked as a command, and `for x do ... done` no longer hides its body. A path held in a loop variable or a variable set earlier on the line is judged by write and read rules as each value it can take, as well as typed (`for f in migrations/*.sql; do sed -i ... "$f"; done`, `F=.env; cat "$F"`). Every word of a loop's list is used. A value is worked out where it is assigned (`D=a; F=$D/x; D=b` gives `F` the value `a/x`; its text as typed is still read where it is used, as before, so `b/x` is judged too), `+=` appends, and `declare`, `local`, `readonly` and `typeset` set a value as `export` does. A path made from a command's output, or from a name set by `read`, `mapfile` or `printf -v`, is opaque. A line has an allowance of 4,096 such paths and 128 KiB of their text; a trim such as `${f%.ts}` counts by the work it takes, and past the allowance the line is opaque.
- **More of a shell line is read.** A shell that reads its script from standard input while given arguments (`bash -s -- prod <<'EOF'`, `bash /dev/stdin`), command substitutions in an unquoted here-document, `watch`, ANSI-C strings (`$'...'`), which end where bash ends them and decode escapes to the bytes bash makes (`\u`, `\U`, `\c`, `\x{...}`, octal, and a NUL byte that ends the value), the value options of `env -a` and `xargs --process-slot-var`, a long option of `env` or `sudo` by any unique start (`env --ch=dir`), PowerShell switches written with two dashes (`pwsh --command`, `--enc`), and `setarch` with its architecture names (`x86_64`, `i386`, `uname26` and others), `arch`, `noglob`, `nocorrect`, `sem` and `sg -c`. `env -C`, `sudo -D` and `run0 --chdir` are followed like a `cd`. A line break after `|`, `|&`, `&&` or `||` continues the pipeline or list, as in bash, so `curl ... |` with `sh` on the next line is a script piped into a shell. A fixed text piped into a shell (`echo '...' | sh`, a plain `printf`, `cat` of a here-document) is read for the commands in it, and the line stays opaque; a shell inside a subshell or group later in a pipeline reads the pipe as well. A `<<` inside `(( ))` no longer opens a here-document, and `a[0]=x cmd` no longer hides `cmd`.
- **Lines Ratchet cannot follow are opaque**, so a rule with `on_opaque: ask` or `deny` stops them: a line that defines an alias, an encoded PowerShell command (`-EncodedCommand`, `-enc`, `-e`), and a write or read through a link the line made itself (`ln -s .env a && cat a`).
- **Codex: a shell call given as an argument list is read with its words quoted**, so a script handed to any spelling of a shell (`/bin/zsh -lc`, `bash -l -c`, `/usr/bin/env bash -c`) is checked by your rules. The 0.3.0 reading is kept as well, and a deny from either stands. `env NAME=value <shell> -c '...'` is read through to the script, and a call with a `workdir` in its input is also judged from that directory.
- **Write rules cover a Codex patch run from the shell** as `apply_patch` or `applypatch`, with the patch as its argument, a here-document, or a fixed text piped into it (`cat <<'EOF' | apply_patch`): every file it adds, updates, deletes or moves to is a write. A patch it reads from a file or from another command is opaque.
- **The agent can no longer run `ratchet hook` itself, or `ratchet update` with `--version` or `--skip-attestation`.** A payload piped into the hook entry could record a test run that never happened; picking the release or skipping its attestation is for people. They are refused as `ratchet sync --bin` already was, also past a global option with a value (`ratchet --color never ...`) and through package runners, `uv`, `uvx`, `pipx`, `poetry`, `bundle`, `mise`, `direnv` and `nix` among them. `ratchet update` and `ratchet update --check` are unchanged.
- **Symbolic links are resolved once per hook call, within a budget of filesystem calls and of time.** A link loop in the repository, or a line of thousands of paths, could push the hook past its deadline, and the call was allowed. Now a loop resolves to nothing, as for the kernel, and each link is read once per call. The hook stops resolving after about 16,000 filesystem calls or 40 ms into its 100 ms deadline (both stretched by `RATCHET_DEADLINE_SCALE`), and a line or a write or read tool's path that needs more is denied under an enforced write or read rule. `ratchet try` keeps to the filesystem budget only, so its answer does not depend on the machine.
- **The hook keeps to its deadline on long and deeply nested lines.** A line with many `((`, or with loop variables or assignments inside thousands of nested groups, took time that grew with the square of its length and could reach the deadline, where the call was allowed. Such lines are read in linear time. The limit of 4,096 commands a line applies to each kind separately (typed on the line, run by a launcher or a nested script, read a second time such as a here-document's substitutions or a piped text), so a long run of readings no longer pushes a typed command off the list.
- **A deny is not counted as a fail-open.** A deny that came after the hook's deadline, and one given at the deadline in a repository with `on_opaque: deny` or `fail_closed: true`, counted toward the three internal errors that switch Ratchet off for a session. A strict repository whose hook kept overrunning went silent; it now keeps denying.
- **A broken `.git` below the root no longer moves the repository root.** An empty or bogus `.git` in a subdirectory switched the repository's rules off for paths under it. A nested repository with no rules of its own (a submodule, a nested clone) is now judged by the rules of the repository around it.
- **A guidance file added in a package directory is enforced from the next hook call**, without waiting for the plan to be rebuilt. Of the directories two levels down, those holding a `package.json`, `Cargo.toml`, `go.mod` or `pyproject.toml` are watched ahead of the others, within the limit of 128 directories, so this holds in a repository with many directories too. The plan cache format is now 6, so the first hook after upgrading rebuilds it.
- **`git clean` and `git rm` flag clusters.** `deny: git clean -fd` also stops `-df`, `-fdx`, `-xdf`, `-f -d`, `--force -d` and the dry run `-fdn`, as `rm -rf` already did, and `git clean --fo -d` (git takes any unique start of a long option) and `git -c clean.requireForce=false clean -d`. `deny: git rm -rf` covers `git rm --fo -r`. Other programs still match a multi-letter single-dash flag as written (`go test -race` is not split).
- **`git --attr-source <tree> <subcommand>`** is read with the tree as a value, so rules on the subcommand apply.
- **A rule with `on_opaque: ask` or `deny` reads a git shell alias and a `name=value` word** behind a program Ratchet does not read through: `git -c alias.p='!npm i' p`, `git config alias.x '!npm i'` and `mytool X='npm i'`. Git config given in the environment (`GIT_CONFIG_COUNT` with `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n`, `GIT_CONFIG_PARAMETERS`, `--config-env`) is read as `git -c` is. The data that `gh api -f` / `-F`, `curl -d` / `-F` and `kubectl annotate` / `label` send is not read as a script.
- **A `when: read` rule covers Claude Code's `Grep` tool** for the file its `path` names. A plan with a read rule registers a `Grep` hook.
- **More write forms**: `perl` and `ruby` in-place edits with `-l` or `-0` in the same cluster (`perl -0pi -e`), `git checkout --ours` / `--theirs` (also `-2` / `-3`, and any unique start such as `--our`) with each file it names, `ln` and `install` into an existing directory, `find . -delete` after a `cd`, and `wget -p` / `--page-requisites`, which saves files as `-r` and `-m` do. An abbreviated negation of `git rm --cached` (`--no-cach`) or of `wget --spider` (`--no-spi`) keeps the write.
- **Finish rules take less as evidence of a test run.** `cargo test --no-run`, `cargo test -- --list`, `pytest --collect-only`, `jest --listTests` and `go test -list` no longer count, nor does a run after `git stash` on the same line, on a line that redefines the test program, or on a line with a `trap`, which can hide its exit status. A run after a `cd` into another directory, with another `--manifest-path`, or with `-- --ignored` counts only for a rule with `scoped: yes`.
- **Stop keeps measuring from the session's base when the session rewrites its own commit.** `git commit --amend` or a soft reset and a new commit turned the finish and commit rules off. Stop reads `HEAD`'s reflog, not commit dates or remote-tracking refs, to tell whether the session rewrote its own commits, so a backdated amend is checked too. A switch to another branch, a rebase or a cherry-pick is still measured from the new `HEAD`, and Stop says so once.
- **With more than 200 changed files, finish rules are still decided.** Files older than the session no longer count toward the limit, and only the artifact (`when: commit`) rules are skipped, with a line saying CI checks them.
- **The workflow `ratchet ci init` writes verifies the provenance of the ratchet it installs, and fails if it cannot.** Its install step gives `gh` the job's token (`GH_TOKEN`, `attestations: read`) and sets the new `RATCHET_REQUIRE_ATTESTATION=1`, which both installers and `ratchet update` read: with it set they install nothing that `gh` did not verify. The step installs the pinned release into the job's temporary directory on every run, so a `ratchet` already on a self-hosted runner is not what runs, and a failed download of the installer fails the step. The workflow checks out with `persist-credentials: false`, so the job token is not left in the workspace's git config.
- **A release whose build provenance cannot be attested is not published.** A failed attestation stops the release workflow before the GitHub release is created, the Homebrew tap moves or the crates are published. `install.ps1` resets the exit code before `gh attestation verify`, so a `gh` that did not run cannot count as a verified archive.
- **A prerelease tag is released as a prerelease.** A tag such as `v0.5.0-rc.1` becomes a GitHub prerelease: never marked latest, not published to crates.io on push, and the Homebrew tap does not move to it. `ratchet update` (and `--check`) and both installers stop rather than install a prerelease unless it is named, and `ratchet update` orders versions by SemVer precedence (`-rc.10` after `-rc.2`, a release after its prereleases).

### Added
- **`capture_exit: yes` on a `when: finish` rule with `require:` (Codex CLI, Unix).** Codex does not report the exit status of a shell call, so a test run was judged by its output. With the key, Ratchet rewrites the call it recognises as the rule's test run so that the exit status is printed on a last line bound to the session, the call and the command, and reads it back in `PostToolUse`. Only a call this session's `PreToolUse` rewrote counts, while the plan has the key, and a status of 0 does not outweigh a failure summary in the output. The agent sees the wrapped command, and Codex's own approval still applies to it. A call a rule denies or warns about is never rewritten. Also `require.capture_exit` in `.ratchet/checks.yaml`. Checked in Codex CLI 0.177.4: a failing run blocks the finish, and a passing run lets it end. Thanks to @borjamoskv, whose #17 proposed it.
- **`max_blocks: N` (1 to 5) on a `when: finish` rule with `require:`.** The rule may block the finish up to N times in one turn that its blocks keep going, whatever the agent edits in between, and never when the turn ends with a question. The default of 1 keeps today's behaviour. Stop records carry `continued`. From #17 as well.

### Fixed
- **`ratchet init`: a Japanese force-push ban on one branch protects that branch** (#30). 「`main` では force push 禁止」 and 「main ブランチでは…」 propose `no-force-push` for `main`, as 「main へ force push しない」 does. The rule is narrowed to a branch only when every sentence that bans force-pushing names that same branch: a list of branches (「main・develop では」), a sentence that widens the ban (「main でも他のブランチでも」), 「production では」 or 「release では」 without ブランチ (an environment, not a branch), and a second sentence that bans force-pushing everywhere all keep the ban on every branch. Thanks to @kiskyk.
- **`ratchet init`: Japanese edge cases** (#30). 「禁止しない」「禁止しません」「禁止せず」 are not prohibitions. 「`.env` は作成してはいけない」 proposes `no-env-edits`. A quoted or parenthesised `--force-with-lease=<ref>` no longer hides a force-push ban. A clause before an append-only migration rule (「デプロイ時に、既存のマイグレーションは変更不可」) does not cancel it, a rule the project adopted (「…追記のみとした」) counts, and 「…とは限らない」 and 「…だった」 propose nothing. 「必要なら `git push` してもよいが、`git push --force` は禁止。」 is unconditional after 「が、」, as in English.
- **`ratchet init`: a ban on a cluster of short flags covers every spelling of it**, for the programs whose short switches combine (`git`, `docker`, `podman`, `cp`, `mv`, `chmod`, `chown`, `ln`, `rsync`; `rm` already was). "Never run `git clean -fd`" gave a rule that matched that one word; it now covers `-df`, `-f -d` and the long spellings (`cp --recursive --force`, `docker system prune --all --force`). A cluster of more than three letters is left as prose.
- **`ratchet init`: a test sentence that names the runner the test script runs** (`npx jest`, `pnpm vitest`, `node --test`) proposes `tests-fresh`, and `no-lockfile-edits` comes only from a sentence that forbids editing the lockfile, not from one that names it.
- **`ratchet init`: a banned command of several words ends at its last word.** "Never run `npm run build`" no longer blocks `npm run build:web`.
- **`ratchet init`: a ban the sentence limits is not enforced everywhere.** A ban that holds only sometimes ("in watch mode", "before the tests pass", "except when", 「…まで」) is left as prose, with the reason; one limited to a place ("in this package"), to the main checkout, to a pair of commands run together, or to a subject other than the agent is proposed at `warn` at most; a rule that would also block the alternative the sentence recommends is not proposed.
- **`ratchet init`: every ban in a sentence is read, and TypeScript is not a command.** "Never run X and never run Y" proposes a rule for each. ``Don't use `as any` `` no longer proposes a rule for a program called `as`.
- **`ratchet init`: two lockfiles of different package managers name no manager.** With `bun.lockb` and `package-lock.json` and no `packageManager` field, init no longer picks one by a fixed order and bans the other; it says to remove the stale lockfile. A `packageManager` field still decides. A package-manager rule now comes only from a sentence that bans the other manager.
- **`ratchet init`: a lockfile ban that names the file is a lockfile rule** ("Never edit `pnpm-lock.yaml` by hand", also `package-lock.json`, `yarn.lock`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `go.sum` and others).
- **`pnpm-only` and `yarn-only` suggest `pnpm exec` and `yarn run` for `npx`**, which run the project's installed binary, not `dlx`, which fetches it.
- **`ratchet init`: `no-new-suppressions` covers `@ts-expect-error` and `#[expect(...)]` when the guidance bans them**, and leaves them allowed when it recommends them over `@ts-ignore` or `#[allow]`.
- **`ratchet init`: a test sentence that names another runner does not require the detected command**, a typographic apostrophe reads as an ASCII one ("Don’t run `cargo publish`."), and no rule is proposed from text that is not an instruction: prose under `<!-- ratchet: advice -->`, a question, a ban quoted as an example, or what someone said. A ban under an advice heading such as `## Guidelines` is still proposed.
- **A glob written in quotes in a rule block's `deny`, `in` or `after` list is read without the quotes** (`deny: "**/SKILL.md"`). The quotes were part of the glob and it matched nothing, so rules written that way, including the form the guide showed, start catching what they name. An `except` glob keeps its quotes, since removing them would let through paths that were denied, and `ratchet lint` warns about it (W108).
- **A path glob written with a `/` at either end is read from the repository root.** In `deny` (write and read rules), `in` and `after`, `/migrations/**` is `migrations/**`, `docs/` is `docs/**` and `/` is `**`. Such a glob matched nothing before. An `except` glob written that way is left as it is, and `ratchet lint` warns about it (W108).
- **W102 calls a claim enforceable only when its rule passes its own examples**, and a bare `--` in a quoted command is no longer taken for a flag, so ``Never run `git checkout -- .` `` gives a valid rule.
- **`ratchet lint --fix --rules` writes the rule blocks that pass lint** and lists each one it leaves out with the error (`rule_fixes.skipped` in `--json`). One block that failed its own examples cancelled every insertion in its file. It also no longer gives a new rule an id another file already has (`no-npm-publish-2`).
- **W103** no longer reports a file the guidance tells the reader to write, save, copy, move or create ("Write the final report to `reports/week-42.md`"), and now checks a path cited with a line, an anchor or a test after it (`src/main.rs:42`, `docs/setup.md#install`, `tests/test_x.py::test_y`).
- **`ratchet try` reports the commands the hook refuses as human-only** as a deny (exit 1, a `human-only` finding in `--json`). It said allow.
- **No longer taken as writes:** `git rm --cached <file>` and `git restore --staged <file>`, which change only the index (with `--worktree` a restore still is), and `wget --spider <url>` without `-r` or `-m`, which saves nothing.

### Changed
- **Hook latency is unchanged for ordinary lines.** Median of 600 `ratchet hook PreToolUse` processes per case, run in turn with 0.3.0: an allowed command 1.42 ms and 1.40 ms, a denied one 1.32 ms and 1.28 ms, a plan with twenty patterns 1.51 ms and 1.48 ms. `lint` on 300 skills 45.2 ms and 43.9 ms, `check --ci` 63.0 ms and 62.5 ms. A line of thousands of paths costs more, since every path is now resolved: `rm` of 2,000 files under a write rule takes about 11 ms, where 0.3.0 took 2 to 3.5 ms and judged only the first 64. The Linux binary is about 250 KB larger (4.98 MB).
- **Crate API.** `ratchet_core` (`ratchet-rules-core`): `FreshnessSpec` has `capture_exit` and `max_blocks`, `StopContext` has `max_blocks` and `chain_blocks`, `StopRecord` has `continued`, and `SimpleCommand` has `bound_reads`. `freshness::evidence_with_captured_exit`, `action::RESOLVED_WRITE_TARGETS` and `action::MAX_WRITE_FINDINGS` are new, and `action::evaluate_command_writes` asks its closure about every target. `ratchet_io::paths::Resolver` (with `until` for a time bound) and `ratchet_io::git::rewritten_from` are new. `ratchet_hook` exports `HumanOnlyDenial` and `GLOBAL_OPTIONS_WITH_VALUE`. `ratchet_syntax::ja::conditional_governs` is new. In `ratchet-cli`, `Toolchain` has `test_runner`, `LintReport` has `diagnostics`, `enforceable` and `failing_rule`, and `apply_rule_fixes` returns the blocks it skipped (`LintFixResult.skipped`). Code that builds these structs with a literal has to set the new fields.

### Upgrading
- **Run `ratchet sync` after upgrading** if a plan has a `when: read` rule (the new `Grep` hook) or a `capture_exit` rule (the Codex `PreToolUse` entry); `ratchet status` shows the hooks as stale until you do.
- **Rewrite the CI workflow with `ratchet ci init --force`** to get the new install step, then re-apply local edits. The new step fails closed: an attestation outage, or a runner without `gh` (self-hosted, or GitHub Enterprise Server, where the job token is not valid for github.com), fails the job. To go on with the checksum alone, replace the `RATCHET_REQUIRE_ATTESTATION` line with `RATCHET_SKIP_ATTESTATION: "1"`; removing the line alone does not help while `GH_TOKEN` is set.
- **A rule can deny what it let through before**: every path a command writes and every file a line reads, resolved through links; a line too long to resolve within the hook's budget; loops and variables; the forms listed under Security; the `git clean` / `git rm` clusters; and a glob written in quotes or with a `/` at either end. A rule with `on_opaque: ask` or `deny` also stops the lines that are now opaque.
- **Allowed where it was stopped**: `git rm --cached`, `git restore --staged` and `wget --spider` without `-r` / `-m` (see Fixed), and the commands a `ratchet init` rule no longer covers (a cluster's other spellings are covered; `npm run build:web` is not `npm run build`). Rules already in a repository are not changed; re-run `ratchet init --dry-run` to compare.
- **An agent cannot run `ratchet hook`, `ratchet update --version` or `ratchet update --skip-attestation`.** Run them yourself.
- `ratchet lint --strict` in CI can fail where it passed: W103 checks paths with a line or anchor, and W108 reports a quoted `except` glob or one with a `/` at either end. A `bad:` example written with a leading `/` for a `deny` glob written the same way now fails with E003: drop the `/` from the example.

## [0.3.0] - 2026-12-12

Accuracy, security and speed. A `when: write` rule now reads far more of a shell line, `ratchet init` proposes the rule a sentence states in more cases and in Japanese, `ratchet update` checks who built an archive, and `lint` and `check --ci` are faster on large repositories. Two new lint codes and one new starter pack. The crate `ratchet-syntax` has breaking changes, which is why this is 0.3.0 and not 0.2.3.

### Security
- **A `when: write` or `when: read` rule follows a `cd`.** A path on a shell line was read from the directory the line starts in, so with `deny: migrations/**`, `cd migrations && rm 001.sql` and `(cd migrations; rm 001.sql)` were not writes to `migrations/001.sql`. This was a documented limit for read rules and held for write rules as well. The lexer now keeps where each shell scope may be: a `cd` counts for the commands joined to it by `&&` and after `cd x || exit 1`, and past the end of that list both places count, because a `cd` that failed leaves the shell where it was. It goes through `pushd` and `popd`, groups, subshells, `sh -c` and `eval`. A `cd` to a place the line does not spell out (`cd "$DIR"`, `cd -`, `cd ~`, a glob, `CDPATH`) is not followed: the path is read from the starting directory as before, and a write rule that sets `on_opaque: ask` or `deny` asks about or denies a relative write behind it.
- **A command that takes a directory is a write to the files beneath it.** `rm -r migrations`, `mv migrations old`, `git rm -r migrations` and `find migrations -delete` are caught by `deny: migrations/**`. So is `rm -rf apps/web/migrations` by `deny: **/migrations/**`. A directory is not listed to see what it holds: `rm -rf node_modules` is not a write to `**/SKILL.md`, `rm -rf apps/web` is not one to `**/migrations/**`, and `find . -name '*.pyc' -delete` is not one to `migrations/**`.
- **A write rule reads more programs.** `git rm`, `git mv`, `git restore`, `git clean` and `git checkout` with paths (also behind `git -C dir`), `perl -i` and `ruby -i`, `ln`, `install`, `curl -o`, `-O` and `--output-dir`, `wget` with `-O`, `-P` or the name from the URL, and `find` with `-delete` or `-exec rm`. What a write rule does not follow is listed in [the guide](docs/GUIDE.md): `rsync`, `tar`, `unzip`, `patch`, `git apply`, `git reset` and `git stash`, an interpreter's own code, a script file, and wildcards.
- **`ratchet update` and both installers verify the build provenance of an archive.** The checksum comes from the same release as the archive: it says the download is whole, not who built it. Where `gh` is installed and signed in, the attestation of the archive is verified (built by this repository's release workflow, from the tag asked for), and an archive `gh` refuses is not unpacked. Without `gh`, signed out, with an old `gh`, or for a release before 0.2.1 they install on the checksum and say that the provenance was not checked and why. `ratchet update --skip-attestation`, or `RATCHET_SKIP_ATTESTATION=1` for the installers, leaves the step out. `update --json` has `attestation` and `attestation_detail`.

### Added
- **`W112`: a skill permission for a command a rule denies.** A `Bash(...)` entry in a skill's `allowed-tools` (`Bash(npm publish:*)`) next to a `level: enforce` rule that denies the command (`deny: npm publish *`). The harness would not ask about the command; the hook stops it each time. An entry wider than the rule (`Bash(npm:*)`) is not reported.
- **`W113`: two versions of one skill.** Two `SKILL.md` files under `skills/` directories of one project (`.claude/skills/release/`, `.agents/skills/release/`) with the same `name` and different text, so each harness follows its own. Copies with the same text and symbolic links are not reported, and neither are skills of two packages or two plugins. Neither code fires on the 80 repositories of the corpus. For `W113` the 14 skill names found there in two directories are identical copies. For `W112` the corpus says little: 4 skills there have a `Bash(...)` entry, and none of their repositories has a rule to hold it against.
- **`ratchet add guard`**: a starter pack with one `when: write` rule, `no-rule-edits`, that keeps an agent from writing the guidance files, `.ratchet/`, the skills and rules directories of each harness, and the hook files Ratchet installs. It is not proposed by `ratchet init`; add it where people, not agents, change the rules. With the write-rule changes above it also covers `rm`, `mv`, `git checkout --` and a `cd` into those directories.
- **Every `ratchet init` template reads Japanese via a shared grammar (#12)**: unified the five v0.1.4 Japanese template matchers (`package-manager`, `no-env-edits`, `no-force-push`, `no-verify`, `tests-fresh`) and added the remaining six (`no-lockfile-edits`, `migrations-append-only`, `no-skipped-tests`, `no-new-suppressions`, `no-release-builds`, forbidden symbols) on top of shared grammar in `ratchet-syntax/src/ja.rs` (`prohibitions`, `verb_stems`, `prohibited_verbs`, `forbidden_head`, `same_clause`), covering verb lists (`コミット・ログ出力しない`, `〜したり〜したりしない`), restrictions (`だけ`/`のみ`), bold targets, asides, `含めない` with repo context, `認めない`/`許可しない`, and `NG`. See "Japanese" under W102 in `docs/SKILL-FORMAT.md`.
- **Random input in the test suite.** `cargo test` builds guidance files and command lines at random from the words the checks look for, in English and Japanese, and runs them through `lint`, `init`, `test`, the hook and `try`: none may end in an internal error. A weekly workflow runs a longer series from a new seed.
- **`scripts/timing.py`** times the hook, `lint` and `check --ci` for one binary, or for two run in turn. CI runs it against the latest release, and runs each installer against the latest release on Linux, macOS and Windows; neither job is a required check.

### Fixed
- **`ratchet lint <dir>` reads the skills of a harness it has no name for.** `ratchet lint` with no path, and the hooks, read `.<name>/skills/**/SKILL.md` at the root of a repository (`.pikiclaw/skills/review/SKILL.md`). `ratchet lint .` skipped every hidden directory other than those of the harnesses it knows, so it read fewer files than `ratchet lint` did in the same repository. A directory walk now enters the `skills/` directory of any hidden directory, and nothing else of it. On the corpus this reads the skills of two more repositories: 21 more findings, of which 15 are right and 6 are one runtime output directory that a skill written in Chinese says reports are saved to; stale-reference recall there goes from 438 to 481 of 851 moved files.
- **`ratchet init`: "do not commit `.env`" is not a rule against editing it.** A sentence that forbids committing, staging or pushing a secret file (also 含めない and コミットしない) proposed `no-env-edits`, which blocks writing the file, so an agent told "defined in `.env`, do not commit" was stopped from creating `.env`. Such a sentence is now left as prose, with the reason. A sentence that forbids editing still proposes the rule.
- **`ratchet init`: a ban on several symbols bans each of them.** ``Never use `Time.time` or `Time.deltaTime` `` proposed a rule for one of the two. `A or B`, `A, B`, `A/B`, and in Japanese `や`, `と`, `・` and `、` now give a rule each; what the sentence offers in their place (``use `safeParse` instead``) is not banned with them.
- **`ratchet init`: a file name is not a symbol.** ``Never use `wrangler.deploy.json` for `--local` `` proposed a line check for the text `wrangler.deploy.json`. A name with a file extension is left as prose.
- **`ratchet init`: a ban that holds in one context is not made repository-wide.** ``Never use `requireSession()` inside Server Actions`` (inside, within, when, while, unless, except, の中で, 以外, の場合) is left as prose, since a line check would flag every other use. A ban that names a place more loosely (``in components``, `では`) is proposed at `warn` at most, as a hedged sentence is, where the default is `enforce`.
- **`ratchet init`: the package manager rule quotes the sentence that names the manager.** A sentence about `pnpm-lock.yaml` was quoted as the source of `npm-only`, because `pnpm` is in the file's name.
- **`no-verify` and `no-lockfile-edits` false positives on non-git hooks and OS lockfiles**: guidance about agent/harness/React/webhook hooks (e.g. Claude Code / Cursor / `PreToolUse` / `UserPromptSubmit` hooks) without explicit git-hook terms in the same clause no longer proposes `no-verify`/`no-hooks-path`/`no-hook-env-bypass`, and guidance about OS synchronization lockfiles (`flock`, PID files, `/var/lock/`, `$TMPDIR`, sockets) without package-manager context in the same clause no longer proposes `no-lockfile-edits` (both English and Japanese).
- **Japanese W102 & `no-force-push`**: `禁止でない` is a negation, not a prohibition; `〜ではだめ` and `〜ではいけません` are prohibitions; `--force-with-lease=<ref>` directly followed by a non-ASCII character no longer swallows the rest of the sentence.

### Changed
- **`ratchet check --ci` reads the guidance files of a commit in one git child** (`git cat-file --batch`) and not one per file. 300 skills and a branch that changes one file: 84.6 ms, from 689.6 ms.
- **`ratchet lint` no longer grows with the square of the number of files that name a missing path.** git is asked once for a repository, and the repository is listed once. One missing file per skill: 100 skills 18.8 ms (was 63.1), 300 skills 46.8 ms (was 313.8), 600 skills 94.4 ms (was 1,586.1). The findings are the same: the corpus matches its snapshot and `--json` on the 300-skill repository is byte for byte what it was.
- **The regex crates are built for speed.** `ratchet lint --all` over the 80 corpus repositories: 0.50 s, from 0.55 s.
- **Hook latency is unchanged.** Median of 600 `ratchet hook PreToolUse` processes per series, run in turn with the 0.2.2 release: an allowed command 2.04 ms and 2.09 ms, a denied one 1.79 ms and 1.81 ms, a plan with twenty patterns 1.99 ms and 2.04 ms. The Linux binary is about 240 KB larger (4.73 MB).
- **Breaking (`ratchet-syntax::ja`)**: replaced the v0.1.4 Japanese matcher helpers with the shared grammar API, removing the public items `HEDGE_MARKERS`, `is_hedged`, `is_disqualified`, `prohibits_following`, `positive_follows_ok`, and `clause_prohibits` in favor of `prohibitions`, `verb_stems`, `prohibited_verbs`, `forbidden_head`, `same_clause`, `is_non_instruction`, and `forbids_before`.
- **Japanese grammar behavior (`ratchet-syntax::ja`)**: `ja::has_preceding_conditional` now trims trailing punctuation and whitespace before checking the current sentence, and `ja::classify` also marks restriction endings (`だけ`/`のみ`/`のみ使用可`), `prohibitions` hits, and parenthesized `find_absolute` hits as normative.
- **Hedged Japanese instructions (`なるべく〜`, `〜ことを推奨する`)**: instead of being dropped outright as in v0.1.4, hedged Japanese instructions with an action verb now propose rules with `hedged: true` and `max_level: warn`, matching English (`Prefer pnpm.`, `Avoid editing .env.`). Verbless `推奨` sentences (`pnpm を推奨する。`) still propose nothing.
- **Crate API.** `ratchet_core::types::SimpleCommand` has three new fields, `write_trees`, `dirs` and `dir_unknown` (left out of JSON when empty), and the methods `each_place` and `place_unknown_for`; code that builds a `SimpleCommand` with a struct literal has to set them. `ratchet_core::skill::Code` has `W112` and `W113`, and `Code::ALL` has 19 entries.

### Upgrading
- A `when: write` or `when: read` rule can deny a command it let through before: one behind a `cd` into the directory the rule names, one that removes or moves a directory above the files it names, and one of the programs listed above. A command is let through where it was stopped only when a `cd` that has certainly run shows the path to be another file: `cd apps/web && rm migrations/001.sql` and `cd apps/web || exit 1; rm migrations/001.sql` are writes to `apps/web/migrations/001.sql`, so `deny: migrations/**` no longer stops them (`deny: **/migrations/**` does). After `cd apps/web; rm migrations/001.sql` the `cd` may have failed, both places are judged, and the rule still stops it.
- A write rule with `on_opaque: ask` or `deny` now asks about or denies a write to a relative path after a `cd` the line does not spell out (`cd "$DIR" && rm 001.sql`). A rule without the key reads the path from the starting directory, as before.
- `ratchet lint --strict` in CI can fail on an upgrade where it passed: `W112` and `W113` are new warnings, and `ratchet lint <dir>` now reads skills under `.<name>/skills/` that it skipped. Fix them, or run `ratchet baseline` once and commit the file. `.ratchet/ignore` leaves a directory out.
- `ratchet init` proposes fewer rules from some sentences and more from others (see Fixed). Rules already in a repository are not changed. If a rule in your files came from "do not commit `.env`" and stops the agent from writing `.env`, remove it and keep the file out of the repository with `.gitignore`.
- `ratchet update` and the installers stop when `gh` is signed in and refuses the attestation of an archive. `--skip-attestation` or `RATCHET_SKIP_ATTESTATION=1` installs on the checksum alone.
- `ratchet-syntax`: the items removed from `ratchet_syntax::ja` are listed under Changed, with what replaces them.

## [0.2.2] - 2026-12-09

More of the hardening of 0.2.1, and three bugs reported since 0.2.0. No new rule kinds and no new lint codes. Upgrade when you can: the first four entries are cases where a rule did not apply.

### Security
- **A command behind more shells and launchers is read.** The POSIX shells `mksh`, `yash`, `hush`, `posh`, `rbash`, `ksh93`, `rksh`, `oksh`, `loksh` and `pdksh` are read as `sh` is. The script of `csh`, `tcsh`, `fish`, `nu`, `elvish` and `xonsh` is read: `-c`, fish's `--command`, `-C` and `--init-command`, nu's `--commands` and `-e`, and a script on standard input. The launchers `setpriv`, `run0`, `prlimit`, `linux32` and `linux64` are followed to the command they start, and so are fish's `and`, `or` and `not`. Before, a `when: run` rule did not see its command behind any of these. Reported by ShieldPi1.
- **A script in a shell syntax Ratchet does not parse makes the call opaque.** The script of `fish`, `csh`, `tcsh`, `nu`, `elvish` and `xonsh` is read as a POSIX script. That finds a command written plainly (`fish -c 'npm install'`, `csh -c 'if (1) npm install'`) and not every form these shells have (`nu -c 'if $x { npm install }'`, `xonsh -c '$[npm install]'`), so a call with such a script is opaque: allowed and recorded by default, asked about or denied where a rule sets `on_opaque`.
- **A rule with `on_opaque: ask` or `deny` also reads a quoted script behind a program Ratchet does not know.** With `deny: npm *` and `on_opaque: deny`, `tmux new 'npm install'`, `ssh host 'cd app && npm ci'`, `docker exec web sh -c 'npm install'` and `mytool --run='npm install'` are denied, as `mytool run npm install` was in 0.2.1. The text is read as a script and its commands are matched; the words of those commands are not read a second time, so a sentence that names the program (`--note 'we moved from npm to pnpm'`) is not a command. Text the lexer cannot read in full (more than 4,096 commands, a quote that does not close, a `case` or a function) is read word by word instead, and the rule's program anywhere in it counts, so the command cannot be put out of reach by what stands in front of it. `gh pr create`, `gh issue comment` and the other `gh` subcommands whose words are text for GitHub are let through, as `git commit -m` is. Only that rule is strict, and a rule without the key reads as before.
- **A nested guidance file is no longer left out by the walk that looks for them** ([#24](https://github.com/itsthecsguy/ratchet/issues/24), reported by Libbum). In a repository with eight or more directories two levels down, the walk runs in parallel, and each worker took its share of the 50,000 entries the walk may read in parts of 256. A part that ran out in the middle of a directory ended that directory: the files and directories after that point were not seen, so an `AGENTS.md` further down was missing from `ratchet lint` and from the plan the hooks enforce, in some runs and not in others. A worker now takes its next part where it is. `ratchet init` and `ratchet setup` had the same walk and the same fix. A walk that does read 50,000 entries says so in `ratchet lint`; it said nothing.

### Fixed
- **`ratchet audit --commits N` reads the commits it was asked for** ([#25](https://github.com/itsthecsguy/ratchet/issues/25), reported by sQuIILL). `git log` was read up to 32 MiB and no further: the report said "across 12 commits" where 20 were asked for, and the commit the output was cut in was counted with the end of its patch missing, so a violation there was lost. The history is now read in parts of 32 MiB to its end, one part in memory at a time, and a part that ends inside a commit is read again from that commit. A commit whose patch alone is larger than 32 MiB is left out and reported ("1 commit was not read"), and so is a scan that runs out of its 15 seconds. `--json` has `commits_requested`, `commits_too_large` and `commits_out_of_time`. `ratchet init` and `ratchet setup` read the same history for the violations they show, 200 commits in at most 5 seconds as before; on a repository with more than 32 MiB of patches in those commits they now read on where they used to stop, so they can take up to those 5 seconds.
- **An unreachable branch in the timestamp of `ratchet log` and `ratchet doctor`** is gone ([#23](https://github.com/itsthecsguy/ratchet/issues/23), reported by hxuhack). The dates it prints are the same.

### Changed
- **`ratchet ci init` pins `actions/checkout` v7.0.1**, which runs on Node 24; v4 runs on Node 20, which GitHub is retiring. The workflows of this repository use it too, with `actions/upload-artifact` v7.0.2 and `actions/download-artifact` v8.0.2. A workflow that `ratchet ci init` wrote earlier is not changed; run `ratchet ci init --force` or leave the pin to Dependabot.
- **Crate API, additions only.** `ratchet_core::action::evaluate_behind_unknown_scripts` and `ScriptRead` (`evaluate_behind_unknown` is unchanged and reads no script), `ratchet_io::git::scan_recent_commits` with `CommitScan` and `MAX_COMMIT_PATCH_MIB`, and the fields `commits_too_large` and `commits_out_of_time` of `ratchet_io::backtest::BacktestReport`. `ratchet_io::git::recent_commits_diff` no longer returns the commit its output was cut in.
- **Hook latency is unchanged.** On a copy of `examples/ts-service`, 400 `ratchet hook PreToolUse` processes per series, run in turn with 0.2.1, each started by the same script (its own time is in both numbers): an allowed command 2.78 ms before and 2.75 ms after at the median, a denied one 2.66 ms and 2.68 ms. With a rule that sets `on_opaque: deny` in the plan and two quoted arguments behind an unknown program, which is where the new reading runs: 3.01 ms and 3.01 ms. The worst lines for that reading under two strict rules (one 60 KB quoted script, 4,000 commands with a quoted argument each) take 8 to 9 ms at the median against a 100 ms deadline.

### Upgrading
- A `when: run` rule now also reads the script of `csh -c`, `tcsh -c`, `fish -c`, `nu -c`, `elvish -c` and `xonsh -c`, and the command behind `setpriv`, `run0`, `prlimit`, `linux32`, `linux64` and a leading `and`, `or` or `not`. A `deny: rm -rf *` rule, for example, now denies `fish -c 'rm -rf build'`.
- If any rule of the plan sets `on_opaque: ask` or `deny`, a call that gives a script to `fish`, `csh`, `tcsh`, `nu`, `elvish` or `xonsh` is asked about or denied, whatever the script is: Ratchet does not parse those languages. Running a script file (`fish build.fish`) is not affected. Use a POSIX shell for the command, or `ratchet approve` it once.
- A rule with `on_opaque: ask` or `deny` and a program in its `deny:` now also stops quoted text that starts a command with that program behind a program Ratchet does not know: `logger 'npm install failed'` under `deny: npm *`, for example, where `logger 'the install failed'` and `echo 'npm install'` are let through. Text with an unbalanced quote or other syntax the lexer cannot follow is read word by word, so `--note "don't run npm install here"` is stopped too. `ratchet approve` allows it once; drop the key from that rule if you do not want this.
- `ratchet audit` can report more commits and more hits than before on a repository with large commits: it now reads what 0.2.1 stopped short of. `--json` has three more keys.
- `ratchet lint` prints one line on stderr when the walk for nested guidance files stops at 50,000 directory entries.

## [0.2.1] - 2026-12-09

A hardening release, from an audit of the hook, the CLI and the release pipeline. No new rule kinds and no new lint codes. Upgrade when you can: several of the fixes below are for cases where a rule did not apply.

### Security
- **A long command line is read in full, or handled as one that could not be read.** Each command on a line carried a copy of the variable assignments made before it, so a line of many assignments and many commands cost the hook their product: 63 KB could take it past its 100 ms deadline, and a hook that reaches its deadline lets the call through. The copies now come out of a fixed allowance. The same line is read in 6 ms (it took 111 ms), and a line that spends the allowance, or makes more than 64 assignments, is *opaque* from that point: what was read is still matched, and `on_opaque` decides the rest.
- **`on_opaque: deny` also covers a call the hook cannot finish.** With that key on any rule, a `PreToolUse` that reaches its deadline, or whose payload is too large to read, is denied. It was allowed. Without the key nothing changes: a call that cannot be checked is let through and recorded, as documented. `fail_closed: true` behaves as before.
- **A rule `pattern:` that lint accepted is a pattern the hook loads.** Lint compiled a pattern with a larger size limit than the hook, so a pattern such as `sk-\w{24}` passed `ratchet lint` and was then dropped by the hook: its rule never fired. Both now compile it in one place (`ratchet_core::pattern`). A pattern written in ASCII is matched with ASCII classes on ASCII text, where the answer is the same and the compiled form is a fraction of the size, so `sk-\w{24}` loads and blocks. A pattern that still cannot fit in 1 MiB is `E001`, and the message says so.
- **A command behind more launchers is read**: `strace`, `ltrace`, `flock`, `taskset`, `chrt`, `chroot`, `nsenter`, `unshare`, `systemd-run`, `pkexec`, `fakeroot`, `unbuffer`, `busybox`, `toybox`, `coproc`, `runuser -u`, and the script of `trap`, `parallel`, `su -c`, `runuser -c`, `script -c` and `flock -c`. `deny: npm *` did not see `flock x npm install`. The human-only guard, which stops an agent from running `ratchet off`, `approve`, `demote`, `wrong` or `uninstall`, also reads the words of a package runner (`npx`, `pnpm exec`, `yarn`, `bunx`, `npm exec`, `corepack`). The list is finite and [SECURITY.md](SECURITY.md) says what is outside it.
- **A rule with `on_opaque: ask` or `deny` is strict about its command behind a program Ratchet does not know.** With `deny: npm *` and `on_opaque: deny`, `mytool run npm install` is denied, and the message names the rule and the words. Only that rule is strict, a program that is given words and does not run them (`which npm`, `grep npm package.json`, `rg npm`, `git grep npm`) is let through, and a rule without the key reads as before. A script in quotes behind such a program (`tmux new 'npm i'`) is still not read.
- **Ratchet does not read or write through a symbolic link that leaves the repository.** A cloned repository can carry a link where Ratchet expects a file of its own: a harness's hooks file, `.ratchet/`, a guidance directory, the lint baseline. `ratchet sync`, `lint --fix`, `baseline` and `ci init` followed it. They now refuse, naming the link, and such a guidance directory is not read. A link to another file of the same repository is followed as before. Temporary files are created, never opened, so a name that is already taken is not written through.
- **`ratchet check --ci` holds a branch cut before the rules to the rules of the base.** When the merge-base had no rules, they were read at the head, so a pull request from an old enough branch brought its own. They are now read at the tip of the base (for GitLab, the target branch), and at the head only for the first rules of a repository. A workflow that checks out GitHub's default merge ref was not affected.
- **A report cannot write to your terminal or to the CI runner.** Text output shows control characters (`\u001b`) where it used to send them, so a file name or a quoted line cannot move the cursor or rewrite a line. In GitHub Actions the text reports of `lint`, `test` and `check` are printed with workflow commands stopped (`::stop-commands::` and a token drawn for each run), so a quoted line cannot add an annotation or a mask; `--format github` does this wherever it runs, and its own annotations stand outside. A `--json` or SARIF document is printed outside that pause, with `##[` inside a string written `#\u0023[`: the same string to a JSON parser, and nothing to the runner. What the other commands print there (`status`, `doctor`), and everything on stderr, an argument error and an internal error included, is written so that the runner reads no command in it.
- **`.ratchet/checks.yaml` with deeply nested flow collections is refused early.** More than 128 levels of `[` or `{` cost the YAML scanner time that grows with the square of the depth, on every hook that had to compile the plan. It is an error before the scanner runs.
- **`ratchet update` downloads into a directory only you can enter**, created new with mode 0700. It used a name in the shared temporary directory that another user of the machine could work out and make first.
- **`serde_json` 1.0.157**, which fixes RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

### Fixed
- **A hook with many `pattern:` rules was slow enough to reach its deadline.** With 20 pattern rules that have no literal text to prefilter on, a `PreToolUse` took 89 ms; it takes 1.7 ms. Recomputing the hook stamp after `ratchet wrong` cost 250 ms on that plan and is no longer measurable.
- **The watchdog could keep a hook alive.** At the deadline it loaded the plan to learn whether a rule is `fail_closed`, with no limit of its own. It now gives that four deadlines and then exits.

### Changed
- **The release pipeline.** Every action in the workflows is pinned to a commit, and Dependabot keeps the pins and the crates current. CI and release builds use `--locked`, and the release build uses no cache. A release starts only for a tag whose commit is on `main` and passed every `Test` job (`scripts/release-preflight.sh`). Release archives carry a build provenance attestation: `gh attestation verify <archive> --repo itsthecsguy/ratchet`. A weekly job runs `cargo audit`. The workflow `ratchet ci init` writes pins `actions/checkout` to a commit.
- **The declared Rust version is 1.85.** It said 1.82, and the locked dependencies need 1.85, so `cargo install --locked` already failed below it. CI now builds with the declared version.
- **SECURITY.md says what Ratchet protects and what it does not**: rules are code, the agent runs as you, what cannot be read is allowed unless you say otherwise, and CI is the backstop.
- **Hook latency is unchanged.** On a copy of `examples/ts-service`, 400 `ratchet hook PreToolUse` processes per series, run in turn with 0.2.0: an allowed command 1.25 ms before and 1.27 ms after at the median, a denied one 2.83 ms and 2.84 ms.

### Upgrading
- `ratchet lint` can report `E001` for a `pattern:` that no hook was able to load. The rule was not being enforced; shorten the repetition or use an explicit class.
- In GitHub Actions, the text output of `lint`, `test` and `check` has a `::stop-commands::` line before the report and a token line after it. A step that reads that text should read `--json`.
- If a harness's hooks file, `.ratchet/` or a guidance directory is a link to somewhere outside the repository, `ratchet sync` now stops and names it. Replace the link with a file or a directory of the repository.
- A rule with `on_opaque: deny` now also denies a call the hook could not finish checking. That is what the key asks for, and on a machine slow enough to reach the hook deadline it shows up as a deny where there was none.
- A `when: run` rule now also reads the command inside `trap '...' EXIT`, `flock`, `parallel`, `strace`, `systemd-run` and the other launchers listed in the guide. A `deny: rm -rf *` rule, for example, now denies `trap 'rm -rf "$tmp"' EXIT`, which it let through before. If the rule did not mean that form, narrow its `deny:` pattern.
- A rule with `on_opaque: ask` or `deny` and a program in its `deny:` now also stops a command that names that program behind one Ratchet does not know: `brew install npm` under `deny: npm *`, for example. `ratchet approve` allows it once; drop the key from that rule if you do not want this.
- A `--json` or SARIF document writes `##[` inside a string as `#\u0023[`. A JSON parser reads the same text; a tool that searches the raw output for `##[` does not find it.
- `ratchet check --ci --base <rev>`: give the base branch or its tip. Rules that the base adopted after the branch was cut are found there.

## [0.2.0] - 2026-12-07

The typechecker release: `ratchet lint` was measured against 80 public repositories with agent guidance files, most of what it got wrong there is fixed, and it gained what a team needs to turn it on for a repository that already has warnings.

### Added
- **`ratchet baseline`: fail only on new warnings.** It records the warnings `ratchet lint --strict` reports today in `.ratchet/lint-baseline.json`. With that file committed, lint holds those warnings back and `--strict` fails only on one that is not in it. An entry is a file, a code and a message, never a line, so an edit above a known warning does not make it new. `--prune` drops entries that no longer fire, `--no-baseline` on `lint` shows everything, and `ratchet check --ci` reports a baseline that grew without `ratchet baseline --reason "..."` as a weakening. `lint --fix --rules` still turns a recorded claim into a rule.
- **`ratchet lint --format sarif` and `--format github`.** SARIF 2.1.0 for GitHub code scanning, with a fingerprint per finding that does not depend on the line. `--format github` prints the text report and then annotations a pull request shows on its lines; GitHub shows ten annotations of a level per step, so the tenth says how many more are in the log. `ratchet ci init` writes a workflow that uses it.
- **`.ratchet/ignore`: leave directories out.** One directory or file per line (no patterns). A listed path gives the plan no rules, picked up by the hooks on the next call, and `ratchet lint` skips it unless it is named. `ratchet status` lists the guidance files it leaves out, and `ratchet check --ci` shows a newly ignored directory as rules removed.
- **`W109`: a skill's name.** The frontmatter `name` of a skill has to be a valid skill name (lowercase letters, digits and single hyphens, at most 64 characters) and, under a `skills/` directory, the name of its directory.
- **`W110`: an instruction your own rules deny.** A guidance file that tells the agent to run a command that an enforced `when: run` rule of the same repository blocks (a skill that says `npx` in a pnpm-only repository) is reported once per file and rule.
- **`W111`: a rule that never runs.** A `check: { ast }` rule is parsed and skipped by every hook and by `ratchet check`, while the sentence it is from counted as covered. Lint now says the instruction is not enforced.
- **Precision corpus** (`scripts/corpus.sh`, `tests/corpus/`): 80 pinned public repositories, a snapshot of the count of every diagnostic code, and a recall measurement that renames files the guidance names and counts how many of the now-stale references lint reports. See CONTRIBUTING.md.

### Fixed
- **W103 was wrong most of the time on real repositories.** On the corpus, 0.1.7 reported 172 stale references; reading them, 2 were right. "Symbol not found in file" fired for any symbol on a line that also named a source file (143 findings, none right); it now needs the sentence to say the symbol is in the file. "Does not exist" fired for paths under a directory a `.gitignore` directory pattern ignores, path patterns such as `docs/ChapXX/XX.Y.md`, files a skill's own scripts write at run time, variables set by a Makefile or a workflow, and lines about another repository. 0.2.0 reports 3 on the same corpus, 2 of them right.
- **Rules `lint --fix --rules` proposed that did not say what the sentence said**: 10 of the 18 it would have inserted on the corpus. "Do not run `npm publish`" became a rule denying all of `npm`, a process lock file became a lockfile rule, "disabled" and "hook" 2,000 characters apart became `no-verify`, and two quoted flags became a rule that blocked each alone. It now proposes 8.
- **W107 for a `CLAUDE.md` kept as a copy of `AGENTS.md`** was reported once per paragraph. It is one finding for the pair.
- **`ratchet lint` in a repository that is itself a skill** (a `SKILL.md` at the top and nothing in the scanned locations) said "no guidance files found": 29 of the 80 corpus repositories. It now lints what `ratchet lint .` would and says so.
- **`ratchet lint .claude/rules`** (a rules directory named as a path) found no guidance files; **`ratchet lint .ratchet/checks.yaml`** linted the YAML as a page of prose and now exits 2 with what reads that file.
- **A path inside a git submodule made every ignore check of its batch fail**, so paths that `.gitignore` covers were reported as missing.
- **The summary line said "0 rules"** for a repository whose rules are all in `.ratchet/checks.yaml`. It reads `6 rules (6 in .ratchet/checks.yaml)`; `--json` keeps `summary.rules` as the count of rule blocks and adds `summary.checks_file_rules`.

### Changed
- **Lint is faster where it was slow.** The largest guidance file of the corpus (1,222 lines, more than a hundred paths under ignored directories): 233 ms to 76 ms, and 116 `git check-ignore` processes to 2. A bare `ratchet lint` on a synthetic repository of 35,007 files with `paths:` rule files: 40 ms to 22 ms, because a glob that matches is now found by looking below its directory instead of listing every file first. Small repositories were 5 to 7 ms and still are.
- **The hint of an enforceable `W102`** names the rule, what it denies when that fits in a line, and the command that writes it, in place of the rule's whole pattern (700 characters for `no-force-push`).
- **`ratchet lint --fix --rules --dry-run` shows each rule block it would write**, and its next step is to write them. `--json` lists them in `rule_fixes.blocks`. After blocks are written in a repository with no hooks, the output says nothing enforces them yet and names `ratchet sync`.
- **`ratchet --help` starts with `lint`, `baseline`, `test` and `check`**, and its workflow starts at `ratchet lint`. `ratchet lint --help` ends with the exit statuses and `.ratchet/ignore`.
- **Recall is measured, and three stale references are no longer reported by design**: on the corpus 0.2.0 finds 438 of 851 planted stale references and 0.1.7 found 441. The three are data files that the skill's own code names. Roughly half are missed by both versions on purpose: a bare file name and a path whose first directory does not exist are not checked, which is what keeps W103 quiet on paths of other projects.
- **Plan cache format 5** (`.ratchet/ignore` is an input). An older cache is rebuilt by the first hook, as after any upgrade. Measured before and after on a copy of `examples/ts-service`, 200 `ratchet hook PreToolUse` processes per series: the p50 of an allowed command was 1.2 to 1.5 ms and of a denied one 1.8 to 2.1 ms both before and after, the difference inside the noise between rounds.

### Upgrading
- `ratchet lint --strict` in CI can fail on an upgrade where it passed: `W109`, `W110` and `W111` are new warnings. Fix them, or run `ratchet baseline` once and commit the file.
- A script that matched the old `W102` hint text (``enforceable as `id` (run `ratchet init` or add ...)``) needs the new form. Messages, which a baseline records, did not change.

## [0.1.7] - 2026-12-07

### Fixed
- **Hooks written by an older version are updated without `ratchet sync`**: the stamp in a hooks file covers the rules, not the binary, so after the upgrade to 0.1.6 an existing block kept its stamp and had no `PowerShell` entries until someone ran `ratchet sync`. The first `SessionStart`, `Stop` or `PreToolUse` hook of each harness after an upgrade now compares the local block with what this version writes, rewrites it when it differs, and says so once when the harness waits for that hook (an `--async` hook has no way to speak, and rewrites the block all the same; the harness reads it from the next session). The block keeps the binary path it already names. The comparison is recorded in the plan cache, which another binary always rebuilds, so it runs once per harness and a warm hook does nothing extra. `ratchet status` and `ratchet doctor --fix` do the same. Committed `--shared` hooks are never rewritten by a hook or by `status`: `ratchet doctor` (a warning) and `ratchet status` say when another version wrote them, and `ratchet sync --shared` or `ratchet doctor --fix` rewrites them for you to commit. A block whose handlers name another binary is left alone, and plain `ratchet doctor` does not tell a local block of an older version from a current one (the next hook or `ratchet status` updates it either way). One case still needs a command: a plan with only `when: run` rules in a session that uses nothing but the `PowerShell` tool starts no hook at all, so run `ratchet status` (or `ratchet sync`) once there.
- **A plan cache on Windows could be stale the moment it was written**: a Windows directory listing carries its own copy of each entry's size and times, and NTFS brings it up to date lazily. The cache recorded its stamps from the listing and checked them against the file itself, so now and then the next hook compiled the plan again for nothing (and a test failed at random on Windows CI). Stamps are now read from the file itself on Windows.
- **`cargo test --no-fail-fast` with a failing target far back in a long output**: such a run ends with `error: 2 targets failed:`, not `error: test failed`. When the failing result line was further back than the part of the output that is read (the last 64 KiB, or less under Codex CLI, which leaves the middle out of a long output), the passing result lines at the end counted as a pass for a piped run or one without an exit status. The line is now read as a failed run.
- **Homebrew tap**: the release workflow could not push the formula (the token was refused), so `brew install itsthecsguy/tap/ratchet` stayed on 0.1.5 through the 0.1.6 release. The tap now has 0.1.6, and the workflow pushes with a deploy key of the tap repository.

### Changed
- **Codex CLI evidence, checked against Codex's source**: for a shell call Codex 0.174 hands `PostToolUse` the output as one string with no exit status, for a passing and a failing command alike (`ExecCommandToolOutput` in its `core/src/tools/context.rs`, and its own hook tests). That is the case 0.1.6 already decides by the test output; nothing changed in the adapter. Not yet confirmed against a live Codex session.

## [0.1.6] - 2026-12-07

### Added
- **Team-shared Antigravity hooks (`ratchet sync --shared`, #15)**: `.agents/hooks.json` joins Claude Code, Cursor, Codex CLI, Windsurf and Gemini CLI as a file a team can commit. The `ratchet` key is written with the same missing-binary wrapper (exit 0, no output, when `ratchet` is not on `PATH`), other top-level keys are kept, no local state marker or `.git/info/exclude` line is written, and `status`, `off`, `on`, `promote`, `demote` and `doctor --fix` keep the shared form. Thanks to @kruschdev.

### Fixed
- **A failing test run in Codex CLI no longer counts as a pass (reported in #17)**: Codex runs `PostToolUse` after a failing command too, and its `tool_response` may be output text with no exit status. Ratchet took every such event as a successful run, so `pnpm test` exiting 1 was recorded as passing evidence and an enforced `when: finish` rule let the turn end. A Codex `PostToolUse` with neither an error nor an exit status is now decided by the test output, the way a piped run already is: a complete passing summary counts, a failure marker records a failed run, and anything else proves nothing, with a finish message that says the harness reported no exit status. A reported exit status still decides on its own, and is now also read from `tool_response.metadata.exit_code`. A test runner whose summary Ratchet does not recognise gets one finish block per set of changes under Codex where it got none before. Thanks to @borjamoskv for the report and the reproduction.
- **Claude Code's `PowerShell` tool is checked like `Bash`**: on Windows, Claude Code sends shell commands through a `PowerShell` tool as well as `Bash`. The hooks block registered its shell handlers for `Bash` only and the hook read only `Bash` as a shell call, so `PowerShell("npm install")` passed a `when: run` / `deny: npm *` rule at `level: enforce`, shell reads and writes of protected files went unchecked, a test run was not recorded as `when: finish` evidence, and the human-only guard did not see `ratchet approve` sent that way. Every unfiltered `Bash` handler (`PreToolUse`, `PostToolUse`, `PostToolUseFailure`; local and `--shared`) is now also written under a `PowerShell` entry, `ToolCall` reads both tools as a shell call, and `ratchet audit` reads `PowerShell` calls from Claude Code transcripts. The command goes through the same lexer as a Bash command. A `when: tool` rule that names `PowerShell` still fires. **After upgrading on Windows, run `ratchet sync` once** (`ratchet sync --shared` for committed hooks): the stamp is unchanged, so an existing hooks block is not rewritten by itself. Thanks to @CasterShell (#16).

## [0.1.5] - 2026-12-02

### Added
- **Slow-hook latency observability in `ratchet doctor`, `ratchet status`, and `ratchet log`**: hooks that complete without timing out yet exceed half their internal watchdog budget (`50 ms` for `PreToolUse`, `100 ms` for `SessionStart`, `250 ms` for `PostToolUse`, `500 ms` for `Stop`) — as well as `check: command` rules taking `>= 1000 ms` (or 50% of their configured `timeout`) — now record structured `slow_hook` events with `duration_ms`, zero overhead on the fast path, and optional `RATCHET_SLOW_HOOK_MS` threshold tuning (`0`/`off` to disable). `ratchet doctor` warns on recorded slow hooks with UTC timestamps and `ratchet log --kind slow-hook` hints (and emits an empty `slow_hooks` object in `--json` outside a git repo), `ratchet status` surfaces counts and max latency without affecting rule hit metrics, and `ratchet log` adds `--kind <KIND>`, `--since <DURATION>`, and `duration_ms` output.
- **Zero-dependency ANSI color styling (`--color auto|always|never`)**: added TTY-aware semantic styling honoring `NO_COLOR`, `FORCE_COLOR`/`CLICOLOR_FORCE`, `TERM=dumb`, and global `--color` across `doctor`, `status`, `audit`, `init`, `setup`, `try`, `check`, `lint`, `log`, and `test`, while preserving identical plain-text output on pipes and non-TTY stdout.
- **Unified JSON contracts & personal/locked rule provenance**: `ratchet test --json` now works without `--models` for deterministic fixture CI; `approve --json` and `update --json` emit `"version": 1` with consistent keys across all branches; `status --json` adds structured `harnesses` plus per-rule `origin` (`sidecar`/`inline`/`personal`) and `locked` fields, and `status`/`try` surface `[personal]` and `[personal, locked]` badges.
- **Windows CI coverage**: added `windows-latest` to `.github/workflows/ci.yml` alongside `cargo check --workspace --all-targets --locked` and `cargo clippy --workspace --all-targets -- -D warnings`.

### Changed
- **~20% smaller release binary (`5.28 MB → 4.22 MB`) and faster hook/audit/lint hot paths**: replaced `globset` (removing `globset`, `bstr`, and `aho-corasick` from the compiled dependency graph) with a zero-dependency Thompson-NFA `FastGlob`/`GlobSet`, enabled `panic = "abort"` in `[profile.release]` backed by a re-entrancy-guarded hook panic handler, switched ephemeral state writes (`last-blocked.json`, `plan.cache.json`, `auto-sync-*.stamp`) to `write_atomic_nosync` (removing the ~4.6 ms `fsync` spike on denied `PreToolUse` calls), slimmed `PlanCache` (v4, omitting fixtures and caching `hook_stamp`), eliminated triple JSON round-trips in all 8 non-Claude adapters, batched Codex multi-file `apply_patch` evaluation, parallelized `ratchet audit` transcript scanning, and reduced regex/sorting overhead in `ratchet lint` and `catalogue`.
- **Unified harness adapters & codebase modularization**: unified `Harness`/`HarnessId`, shared JSON hook file engine (`ratchet-io/src/harness/json_store.rs`), direct adapter translation (`ratchet-hook/src/translate.rs`), and Japanese NLP helpers (`ratchet-syntax/src/ja.rs`); split `types.rs`, `state.rs`, `harness.rs`, `ratchet-hook/src/lib.rs`, `commands.rs`, `lint.rs`, and `catalogue.rs` into focused submodules.
- **Onboarding, `--help`, and lint UX polish**: `ratchet setup` (including `--dry-run`) previews proposed rules and target files and supports `[a] ask`; updated stale `audit` next-step hints and `--help` docs (`ask` level and all 5 `--shared` harnesses); aligned `ratchet check` columns; allowlisted `RATCHET_SLOW_HOOK_MS`, `RATCHET_DEADLINE_SCALE`, and `RATCHET_CONFIG_DIR` in `W103`; replaced repo-local `docs/SKILL-FORMAT.md` in `E001` hints; and added a `ratchet lint --fix --rules --dry-run` hint plus modernized empty-repo guidance output.
- **Release workflow hardening**: added a `preflight` tag-vs-`Cargo.toml` version check in `.github/workflows/release.yml` and replaced `cargo publish || true` with explicit already-published handling, retry backoff on crates.io index propagation lag, and hard failure on real errors.

### Fixed
- **P0 `--shared` hook preservation**: `status`, `off`, `on`, `promote`, `demote`, and `doctor --fix` now preserve committed `--shared` hooks across all 5 supported harnesses (`claude`, `cursor`, `codex`, `windsurf`, `gemini`) instead of overwriting them with local binary paths or creating `.claude/settings.local.json`; serialized `record_fail_open`, `note_healthy`, and `doctor --fix` through `overrides.lock`.
- **Windows runtime & cross-platform fixes**: added `home_dir()` (`USERPROFILE`/`HOMEDRIVE`+`HOMEPATH`) and fixed `state_dir()` (`LOCALAPPDATA`) on Windows, closed file handles before `fs::rename`/lock cleanup, added Windows hook command quoting and `PATHEXT` binary lookup, checked `%ProgramData%\ClaudeCode\managed-settings.json`, added `pwsh` fallback in `ratchet update`, and handled backslash paths in `source_ref`/`shorten_path`.

## [0.1.4] - 2026-12-01

### Added
- **`.pre-commit-hooks.yaml` for `pre-commit` and `prek` (#8)**: exposes `ratchet-check` (defaulting to `--staged`, customizable via `args` such as `--ci`) and `ratchet-lint` (customizable via `args` such as `--strict`) using `language: rust` backed by a thin non-published root package (`ratchet-pre-commit`) so `pre-commit` and `prek` can install directly from a pinned git tag.
- **Windows release artifacts, PowerShell installer, `binstall`, and `ratchet update`**: `.github/workflows/release.yml` now builds and checksums `ratchet-<tag>-x86_64-pc-windows-msvc.zip`, `scripts/install.ps1` verifies SHA-256 and installs `ratchet.exe` on Windows, `crates/ratchet-cli/Cargo.toml` adds Windows `binstall` `.zip` metadata, and `ratchet update` handles Windows `.zip` extraction and safe `.exe` swap.
- **Multi-harness team-shared hooks (`ratchet sync --shared`)**: extended graceful missing-binary fallback hooks beyond Claude Code (`.claude/settings.json`) to Cursor (`.cursor/hooks.json`), Codex CLI (`.codex/hooks.json`), Windsurf (`.windsurf/hooks.json`), and Gemini CLI (`.gemini/settings.json`) without modifying `.git/info/exclude`.
- **Japanese triggers for built-in templates**: `ratchet init` / `ratchet setup` now match Japanese phrasing for package manager rules (`pnpm`/`uv`/`bun`/`yarn`), `.env` write protection, `no-force-push`, `no-verify`, and `tests-fresh` (with negative/hedged Japanese false-positive guards).
- **Opt-in locked personal rules (`locked: true`)**: personal rules loaded from `~/.config/ratchet/user-guidance` can set `locked: true` so a colliding repository rule with the same `id` cannot weaken or override them, surfacing a once-per-session `personal-rule-locked` notice and `ratchet status` note while keeping CI and `ratchet lint` isolated from personal rules.

### Fixed
- **`no-skipped-tests` false positives on string literals and comments**: anchored `#[ignore]`, `it.skip`/`describe.only`, `@pytest.mark.skip`, `t.Skip`, and `@Disabled`/`@Ignore` patterns to line starts so string literals like `"#[ignore]"` and comments are no longer flagged in `ratchet audit` or `ratchet check`.
- **A flag a `when: finish` rule requires counts wherever it stands after the subcommand (#9).** With `require: go test -race`, `go test ./... -race` was not taken as a run of the family, because the family's words were matched in order and the package came first; `cargo test parser --all-features` against `require: cargo test --all-features` failed the same way. A required flag is now found anywhere after the subcommand words and before `--`, with its value when the family gives one (`--fail-on warning`, also as `--fail-on=warning`). A family that opens with a flag (`python -m pytest`) keeps its order.

## [0.1.3] - 2026-12-01

### Added
- **Japanese guidance support (#7)**: `ratchet lint` (W102), `ratchet init`, and the `never_run` template now detect rules written in Japanese (`ratchet-syntax/src/ja.rs`), handling Japanese sentence boundaries (`。！？`), ending-based language selection for mixed JA/EN lines, modality/scope/volition filters, and double-negative obligations.
- **Self-correction rate in `ratchet status` and `ratchet audit`**: surfaces how often blocks lead to a clean retry (`self_correction_rate`, `direct_self_correction_rate`, `direct_self_corrected`, `blocks_evaluated`, `unresolved_blocks`) in both text (`Recovery: ...`) and `--json`, excluding human `ratchet approve` waivers from inflating or penalizing the agent's rate.
- **Homebrew tap, `cargo binstall`, and crates.io packaging metadata**: added `[package.metadata.binstall]` to `ratchet-cli`, Homebrew tap formula automation (`brew install itsthecsguy/tap/ratchet`), and crates.io publish metadata (`ratchet-cli` / `ratchet-rules-core`) so users do not need `curl | sh`.
- **Team-shared Claude Code hooks (`ratchet sync --shared`)**: writes portable hooks to `.claude/settings.json` wrapped in a graceful POSIX fallback (`sh -c 'command -v ratchet >/dev/null 2>&1 || { cat >/dev/null; exit 0; }; exec ratchet "$@"' _ ...`) so teams can commit hooks to git without breaking teammates who do not have `ratchet` installed yet, while preserving existing settings and non-Ratchet hooks.
- **`ratchet approve --read <PATH>` and `--tool <NAME>`**: explicit one-shot approval flags matching `ratchet try` (`--write`, `--read`, `--tool`), with clean conflict validation instead of misparsing flags as shell commands.
- **Windows / PowerShell & CLI shell hardening**: case-insensitive `.exe`/`.cmd`/`.bat` launcher normalization (including Windows drive paths), unwrapping of `cmd /c`, `powershell`/`pwsh -Command`/`-c`, `Invoke-Expression`, and `wsl`, PowerShell write/read target extraction (`Set-Content`, `Out-File`, `Add-Content`, `Get-Content`), skipping `git` global flags (`-C`, `-c`, `--git-dir`, `--work-tree`, `--no-pager`, etc.) before subcommands, and `rm` split/long flag equivalence (`rm -r -f`, `rm --recursive --force`).

### Fixed
- **`never_run` panic on empty backticks**: guidance lines like ``Never use ` `.`` no longer panic during rule extraction.
- **Anti-self-tamper and shell bypasses**: closed `env - <cmd>`, `xargs ratchet` / `xargs -I{} ratchet {}`, `ratchet.exe`, and order-independent / `RATCHET_BIN` / `sync --bin` opaque self-tamper bypasses.
- **`cp`/`mv` into existing directories without a trailing `/`**: `cp /tmp/.env .`, `mv /tmp/.env .`, and `cp foo.txt secrets` (when `secrets/` exists on disk) now expand and judge `dest/basename(src)` in both `PreToolUse` and `ratchet try`.
- **Hook auto-resync debounce poisoning**: `auto_resync_hooks` verifies the on-disk hooks stamp before trusting `auto-sync-<harness>.stamp`, and `ratchet sync` / `off` / `uninstall` update or clear the debounce stamp.
- **Nested skill/rule and personal external-source cache invalidation**: `plan.cache.json` now records directory stamps for nested `.agent/skills`, `.claude/skills`, `.agents/skills`, and nested `rules/` directories, plus external `from.source` files in personal `kind:` blocks.
- **Symlink alias, subdirectory, `ratchet try`, and dual `sed -i` approval parity**: `ratchet approve --write`/`--read` normalizes relative paths from `cwd`; `PreToolUse` and `ratchet try` both match symlink alias waivers across `Write`, `Read`, and `Bash` while keeping reads and writes strictly isolated; and bare `ratchet approve` after a dual read+write block (`sed -i`) waives all blocked kinds from that single call without merging separate adjacent calls.
- **`ratchet audit --json` `configured` flag**, **`ToolCall::Read` finding sort order**, **Windows backslash paths in `is_skill_md_path`**, and **CI/CLI integration test watchdog flakes** (`RATCHET_DEADLINE_SCALE=20` in `.github/workflows/ci.yml` and all CLI test helpers).

## [0.1.2] - 2026-11-30

### Added
- **Shell write-target enforcement**: `ratchet-shell` extracts file write targets from output redirects (`>`, `>>`, `>|`, `&>`, `1>`, `2>`) and file-mutating commands (`tee`, `sed -i`, `cp`, `mv`, `touch`, `truncate`, `rm`, `unlink`, `dd of=`), evaluating them against unconditional `when: write` rules in `PreToolUse` and `ratchet try`.
- **Opt-in `on_opaque` and `fail_closed` policies**: rules can declare `on_opaque: allow|ask|deny` (default `allow`) to prompt or block unparseable/dynamic shell commands, and `fail_closed: true` (default `false`) to fail closed on hook timeout, panic, or corrupt input while keeping default fail-open behavior unchanged.
- **Dead skill frontmatter (`E006`) and zero-match globs (`W108`)**: `ratchet lint` validates YAML frontmatter across all guidance/skill files (including required `name`/`description` in `SKILL.md` frontmatter) and warns when frontmatter `globs:`/`paths:`/`applyTo:` or rule `in:`/`after:`/`scope:` globs match zero files in the repo.
- **Stale symbol and env-var checks (`W103`)**: `ratchet lint` checks backticked identifiers referenced alongside local source files and verifies backticked `ENV_VAR` names against `.env.example` / `.env.sample` / `.env.template`.
- **`when: read` and `when: tool` rules**: block or prompt on sensitive file reads (`when: read`) and MCP or generic tool calls (`when: tool` with optional `pattern:` regex over JSON arguments) across all 9 harness adapters, plus `ratchet try --read <PATH>` and `ratchet try --tool <NAME> [--args <JSON>]`. A read rule covers the read tool and the usual ways a shell reads a file: `cat`, `head`, `tail`, `less`, `grep` / `rg`, `sed`, `awk`, `cut`, `sort`, `base64`, `xxd`, `cp` and `dd` sources, `source` / `.`, and `< file`, including through a symlink. A search pattern or a flag's value is not taken for a file. The hook reads the text of the line and does not run the shell, so it does not follow a wildcard or braces (`cat .e*`), an earlier `cd`, arguments from a pipe (`xargs`), a recursive search over a directory, an interpreter (`python -c`), `git show`, or a program not on that list.
- **Pre-write content scanning and external command checks**: support optional `pattern:` (`content_pattern`) on `when: write` rules (and `ratchet try --write <PATH> --content <TEXT>`) to block secrets or forbidden patterns before a write lands, and `check: { command: ... }` (`command:` + `timeout:` on `when: commit`/`when: finish`) executed with strict bounded timeout and output in `Stop` and `ratchet check` (`--ci`, `--staged`, and worktree).
- **Opt-in user-wide rules**: files listed in `~/.config/ratchet/user-guidance` (for example `~/.agents/AGENTS.md`, `~/.claude/CLAUDE.md`) contribute their ` ```rule ` blocks in every repository on the machine, after the repository's own rules. A repository rule with the same id wins, and `status`, `sync` and `doctor` name the personal rule it replaced (`status --json` carries these notes in a new `notes` array); the hooks say so once per agent session and log one `personal-rule-replaced` event. A mistake in a personal file is a note: that rule is left out and the rest load. Scenario blocks in personal files are not loaded. `ratchet check` and `check --staged` apply personal rules; CI and `ratchet lint` ignore them; `ratchet init`, `setup`, `add <pack>`, `propose` and `audit` never count a personal rule as one the repository has. The plan cache watches the list, each listed file and where the list is looked for and the home directory (`$RATCHET_CONFIG_DIR`, `$XDG_CONFIG_HOME`, `$HOME`); a rule that needs a hook the repository has not registered applies after `ratchet sync`, `ratchet status` or the next hook call rewrites the hooks block, from the next session. `promote`/`demote` edit the personal file. (#1)
- **`.agent/` is scanned like `.agents/`**: rule files under `.agent/rules/**/*.md` and skills under `.agent/skills/**/SKILL.md`, at the repository root and in subdirectories, for `lint`, `sync`, the hooks and `check --ci`. `.agents/AGENTS.md` and `.agent/AGENTS.md` at the root are read too. Reported for Antigravity workspaces that use the singular name. (#3)
- **`ratchet lint --root <DIR>`**: a guidance file that is in no git repository (the `AGENTS.md` of a workspace folder whose projects are the repositories) has its paths checked against `DIR` (`W103`, `W105`). A file inside a repository keeps that repository as its root. (#3)

### Changed
- **`ratchet ci init` pins what it installs.** The generated workflow sets `RATCHET_VERSION` to the release of the `ratchet` that wrote it and fetches the installer from that tag instead of `main`, so a later release cannot change what CI runs. `ratchet check --ci` runs only for pull requests; a manual `workflow_dispatch` run still lints and tests. An existing workflow is not rewritten: run `ratchet ci init --force` to get the new one. (#3)

### Fixed
- **`W103` no longer follows a `cd`.** In `` `cd ../sibling-repo && node scripts/sync.js` `` the script was looked for in this repository and reported missing. A path after any `cd` / `pushd` is now left alone, and after a `cd` that leaves the repository (`..`, `/`, `~`, a variable) so are `npm run ...` scripts and `make` targets. (#3)
- **`ratchet approve "<command>" --list`** (or `--clear`) stored the flag as part of the command; it is now refused, as it is before a command.
- **Write rules reached through a symlink.** A `when: write` or `when: read` rule is now judged against the file a path resolves to as well as the path the agent typed, for the write and read tools and for shell write targets (`echo x > alias`): a file symlink, a symlinked directory (including a new file beneath it), a chain of links, a link whose target does not exist yet (`notes.txt -> .env.local`), and a link from outside the repository that points into it. `ratchet try --write` / `--read` report the same. Hard links cannot be detected.
- **Claude Code never started the hook for an aliased path.** Write and read handlers were registered with a per-glob `if` filter (`Write(**/.env*)`), which compares the path as typed, so a write to `cfg/new.json` with `cfg -> secrets` skipped Ratchet entirely. They are now registered without a filter at every level. An existing hooks block is rewritten by `ratchet sync` or `ratchet status`, at the start of the next agent session, or by the first hook call that notices it is out of date; the harness applies it from the next session.
- **The agent could mute the rule that was holding it.** `ratchet wrong`, `off`, `demote`, `uninstall` and `git-hook uninstall` are refused when the agent runs them through its shell tool, like `ratchet approve` already was (also behind `sh -c`, `env`, `eval`, or an absolute path). A plan with only `when: finish` or `when: commit` rules at `ask`/`enforce` now registers the shell pre-hook this needs; before, it had none. `--help` on those commands is still allowed. `ratchet sync --bin`, `init --bin` and a `RATCHET_BIN=` assignment, which point the hooks at another program, are refused too, as is a `ratchet` command whose subcommand (or a `sync` / `init` / `git-hook` argument) is an expansion. The guard reads the command as written: an agent that deliberately hides what it runs (a variable exported in an earlier call, a script) is outside what it covers.
- **`ratchet approve --write`** matches a write under either the path the agent typed or the path it resolves to.
- **`ratchet try --write`** reads a relative path from the current directory, as the hook does (it used to read it from the repository root).
- **`ratchet approve <command>` approved text the hook never looked up.** It now asks the rules what the command is blocked for and stores exactly that: the one blocked command of a compound line, a word with its quotes removed, or the file a redirect writes or a `cat` reads. Flags after a quoted command are Ratchet's (`ratchet approve "git push origin main" --uses 1 --ttl 2m` stored `--uses 1 --ttl 2m` as part of the command); a command's own flags are kept when it is written as separate words or after `--`.
- **Approvals keep reads and writes apart.** Approving a write of `.env` does not approve `cat .env`, including with a bare `ratchet approve` after a write that two rules blocked.
- **A redirect after a group no longer changes test evidence.** `(pnpm test) > out.log` marked the test run as piped, so its exit status was ignored for `when: finish` rules.
- **`[[ a > b ]]` is a comparison**, not a write to `b`.

## [0.1.1] - 2026-11-29

### Added
- `ratchet update` self-updater (`--check`, `--version <TAG>`, `--force`, `--json`): resolves the latest GitHub release, verifies SHA-256 in pure Rust (`sha2`), sanity-checks the new binary with `--version`, and atomically swaps it into place without needing to re-run `curl | sh`.
- `ratchet approve` one-shot human approval waivers (`ratchet approve [CMD] [--write <PATH>] [--rule <ID>] [--ttl 2m] [--uses 1] [--list | --clear]`): allow a single blocked command or file write once without weakening or disabling the rule. Backed by an exclusive lockfile (`overrides.lock`), multi-rule same-subject deduplication, `tool_use_id` sibling-handler coordination, clean session telemetry (`SessionEntry::Approved`), and an unconditional Bash hook guard preventing agents from self-approving (including in write-only repos).
- `level: ask` rule enforcement level (`shadow < warn < ask < enforce`): emits native interactive confirmation (`permissionDecision: "ask"` / `permission: "ask"`) on Claude Code and Cursor, and gracefully falls back to deny with a `ratchet approve` hint on binary allow/deny harnesses (Codex, Antigravity, Gemini CLI, Amp, Copilot CLI, OpenCode, Windsurf).
- Clear "How It Works" architecture diagram and level guide in `README.md`.

### Fixed
- Serialize all `overrides.json` read-modify-write mutations (`ratchet approve`, `wrong`, `off`, `on`, `promote`, and `PreToolUse` waiver consumption) under an exclusive lockfile so concurrent hook invocations cannot double-consume a single-use waiver or lose updates.
- Include `level: ask` findings in `ratchet check` warning counts and `suggested_demotions` dispute ratios.
- Include required `--reason "..."` flag in all `ratchet demote` CLI hints and documentation examples.
- Update `ratchet ci init` generated GitHub Actions workflow to install Ratchet via `scripts/install.sh` (adding `$HOME/.local/bin` to `$GITHUB_PATH`) instead of an unpublished crates.io package.
- Align `ratchet lint --help` `--rules` description with actual `level: enforce` insertion behavior.
- Harden `scripts/install.sh` to resolve the latest release tag via HTTP redirect (avoiding GitHub API unauthenticated rate limits), support Linux ARM64 (`aarch64-unknown-linux-gnu`), handle `INT`/`TERM` traps cleanly, and point unsupported-platform fallback instructions to `cargo install --git`.
- Scope GitHub Actions workflow permissions to least privilege (`contents: read` by default; `contents: write` only on the release `publish` job), build Linux `x86_64` releases on `ubuntu-22.04` for broader glibc compatibility, and add Linux `aarch64` release artifacts.
- `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.

## [0.1.0] - 2026-11-28

### Added
- Initial release of Ratchet (`ratchet` single Rust binary):
  - `ratchet lint` static skill typechecker (`E001`–`E005`, `W101`–`W107`) with `--fix` and `--fix --rules`.
  - Deterministic tool-call enforcement hooks (~1.8 ms median) across 9 coding-agent harnesses (Claude Code, Antigravity, Codex CLI, Cursor, Gemini CLI, Amp, GitHub Copilot CLI, OpenCode, Windsurf).
  - One-command onboarding (`ratchet setup`), instant dry-run (`ratchet try`), LLM-assisted proposal verification (`ratchet propose --prompt | ... | --stdin`), starter packs (`ratchet add`), historical audit (`ratchet audit`), model benchmarking (`ratchet test --models`), Git pre-commit hooks (`ratchet git-hook`), and CI anti-weakening verification (`ratchet check --ci`).
  - MIT license, prebuilt release installer (`scripts/install.sh`), and comprehensive unit, integration, and end-to-end test suites.
