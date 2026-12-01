# Changelog

All notable changes to Ratchet are documented in this file.

## [Unreleased]

### Added
- Opt-in user-wide rules: files listed in `~/.config/ratchet/user-guidance` (for example `~/.agents/AGENTS.md`, `~/.claude/CLAUDE.md`) contribute their ` ```rule ` blocks in every repository on the machine, after the repository's own rules. A repository rule with the same id wins, and `status`, `sync` and `doctor` name the personal rule it replaced (`status --json` carries these notes in a new `notes` array); the hooks say so once per agent session and log one `personal-rule-replaced` event. A mistake in a personal file is a note: that rule is left out and the rest load. Scenario blocks in personal files are not loaded. `ratchet check` and `check --staged` apply personal rules; CI and `ratchet lint` ignore them; `ratchet init`, `setup`, `add <pack>`, `propose` and `audit` never count a personal rule as one the repository has. The plan cache watches the list, each listed file and where the list is looked for and the home directory (`$RATCHET_CONFIG_DIR`, `$XDG_CONFIG_HOME`, `$HOME`); a rule that needs a hook the repository has not registered applies after `ratchet sync`, `ratchet status` or the next hook call rewrites the hooks block, from the next session. `promote`/`demote` edit the personal file. (#1)
- **`.agent/` is scanned like `.agents/`**: rule files under `.agent/rules/**/*.md` and skills under `.agent/skills/**/SKILL.md`, at the repository root and in subdirectories, for `lint`, `sync`, the hooks and `check --ci`. `.agents/AGENTS.md` and `.agent/AGENTS.md` at the root are read too. Reported for Antigravity workspaces that use the singular name. (#3)
- **`ratchet lint --root <DIR>`**: a guidance file that is in no git repository (the `AGENTS.md` of a workspace folder whose projects are the repositories) has its paths checked against `DIR` (`W103`, `W105`). A file inside a repository keeps that repository as its root. (#3)

### Changed
- **`ratchet ci init` pins what it installs.** The generated workflow sets `RATCHET_VERSION` to the release of the `ratchet` that wrote it and fetches the installer from that tag instead of `main`, so a later release cannot change what CI runs. `ratchet check --ci` runs only for pull requests; a manual `workflow_dispatch` run still lints and tests. An existing workflow is not rewritten: run `ratchet ci init --force` to get the new one. (#3)

### Fixed
- **`W103` no longer follows a `cd`.** In `` `cd ../sibling-repo && node scripts/sync.js` `` the script was looked for in this repository and reported missing. A path after any `cd` / `pushd` is now left alone, and after a `cd` that leaves the repository (`..`, `/`, `~`, a variable) so are `npm run ...` scripts and `make` targets. (#3)
- **Write rules reached through a symlink.** A `when: write` rule is now judged against the file a path resolves to as well as the path the agent typed: a file symlink, a symlinked directory (including a new file beneath it), a chain of links, a link whose target does not exist yet (`notes.txt -> .env.local`), and a link from outside the repository that points into it. `ratchet try --write` reports the same. Hard links cannot be detected.
- **Claude Code never started the hook for an aliased path.** Write handlers were registered with a per-glob `if` filter (`Write(**/.env*)`), which compares the path as typed, so a write to `cfg/new.json` with `cfg -> secrets` skipped Ratchet entirely. Write handlers are now registered without a filter at every level. An existing hooks block is rewritten by `ratchet sync` or `ratchet status`, at the start of the next agent session, or by the first hook call that notices it is out of date; the harness applies it from the next session.
- **The agent could mute the rule that was holding it.** `ratchet wrong`, `off`, `demote`, `uninstall` and `git-hook uninstall` are refused when the agent runs them through its shell tool, like `ratchet approve` already was (also behind `sh -c`, `env`, `eval`, or an absolute path). A plan with only `when: finish` or `when: commit` rules at `ask`/`enforce` now registers the shell pre-hook this needs; before, it had none. `--help` on those commands is still allowed. `ratchet sync --bin`, `init --bin` and a `RATCHET_BIN=` assignment, which point the hooks at another program, are refused too, as is a `ratchet` command whose subcommand (or a `sync` / `init` / `git-hook` argument) is an expansion. The guard reads the command as written: an agent that deliberately hides what it runs (a variable exported in an earlier call, a script) is outside what it covers.
- **`ratchet approve --write`** matches a write under either the path the agent typed or the path it resolves to.
- **`ratchet try --write`** reads a relative path from the current directory, as the hook does (it used to read it from the repository root).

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
