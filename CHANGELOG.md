# Changelog

All notable changes to Ratchet are documented in this file.

## [Unreleased]

### Added
- **Japanese guidance.** `ratchet lint` (W102), `ratchet init` and the `never_run` template now find rules written in Japanese, which the English word lists missed entirely. Sentences end at `。！？`; a sentence whose last character is kana or kanji, and which has hiragana or no English words, is read for absolutes (`必ず`, `禁止`, `〜てはいけない`), prohibitive endings (`〜しない`, `〜しないこと`, `〜するな`), `〜せず、〜する`, bold instructions and prohibitions in asides, while descriptive negatives (`できない`, `動作しない`), partial negation (`必ずしも〜とは限らない`), guesses, hearsay, the past, and negated, quoted, conditional and hedged markers are left out. `never_run` takes a negation only where the sentence ends or a prohibitive form follows, so `使わない理由` and `使わないわけにはいかない` make no rule. See "Japanese" under W102 in `docs/SKILL-FORMAT.md`.

### Fixed
- `never_run` no longer panics on an empty quoted command (``Never use ` `.``).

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
