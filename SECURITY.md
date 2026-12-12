# Security Policy

## Scope

Ratchet executes as a local CLI and tool-call hook binary invoked by coding agents (Claude Code, Antigravity, Codex CLI, Cursor, Gemini CLI, Amp, GitHub Copilot CLI, OpenCode, Windsurf) and Git/CI hooks. Security-relevant areas include:

- **Shell command parsing and rule bypasses** (`crates/ratchet-shell`, `crates/ratchet-core/src/action.rs`) where a denied command could slip past a `when: run` rule
- **Path traversal or write-rule bypasses** (`crates/ratchet-io/src/paths.rs`, `crates/ratchet-core/src/action.rs`)
- **Hook input handling and fail-open behavior** (`crates/ratchet-hook`) — Ratchet never executes untrusted hook payloads and forbids `unsafe` code (`#![forbid(unsafe_code)]`) across every workspace crate
- **Release distribution & checksum verification** (`scripts/install.sh`, `scripts/install.ps1`, `ratchet update`, `.github/workflows/release.yml`)
- **Reading a repository you do not trust** (`ratchet lint`, `ratchet check`): a guidance file or a rule that makes Ratchet write outside the repository, run something `lint` should not run, or print something a terminal or a CI runner acts on

## What Ratchet protects, and what it does not

Ratchet is a guardrail for an agent that is trying to do its job: it stops the command the guidance said not to run, and it does so before the command runs. It is not a sandbox, and these are the limits to plan around.

- **Rules are code.** A `check: { command: ... }` rule runs its command in `ratchet check`, at the end of a turn, and in CI, with no prompt. Guidance files and `.ratchet/checks.yaml` deserve the review a build script gets, and a repository you do not trust should not have its rules run on your machine. `ratchet lint` and `ratchet test` never run a rule's command.
- **The agent runs as you.** It can write the files Ratchet reads. Editing a guidance file, `.ratchet/checks.yaml` or the state directory (a `disabled` file there turns the hooks off) changes what is enforced on that machine. Ratchet blocks the `ratchet` subcommands that do this (`off`, `approve`, `demote`, `wrong`, `uninstall`, `sync --bin`) when an agent runs them, also behind a launcher or a package runner, and you can add a `when: write` rule over the guidance files. Neither stops a determined process. **CI is the backstop**: `ratchet check --ci` reads the rules from the base of a pull request, not from the change under review, and reports a rule that was removed, lowered, narrowed or ignored without a recorded reason.
- **A write or read rule follows the paths a line spells out.** It reads redirects and a fixed list of programs that name the files they change or read, from the directory a `cd` on the line moved to ([the guide](docs/GUIDE.md#shell-command-parsing) has the lists). It does not expand a wildcard, list a directory to see what a recursive command would reach beyond the directory a rule names, follow a `cd` to a variable, or know what `git reset --hard`, `patch`, `tar`, an interpreter or a script file will write. Before 0.3.0 a `cd` was not followed at all, and neither were `rm -r` of a directory above a protected file, `git rm` / `git checkout -- <path>`, `perl -pi`, `ln`, `install`, `curl -o` and `wget -O`.
- **A shell command is read, not run.** The lexer follows shells, `eval` and a fixed list of launchers (see [the guide](docs/GUIDE.md#limits-and-what-is-not-built)). It does not follow an interpreter (`python -c`), a program that runs commands somewhere else (`ssh`, `docker exec`), a package runner (`npx`), or a script file. A rule about `npm` does not see `python -c "import os; os.system('npm i')"`. The script of a shell with a syntax of its own (`fish -c`, `csh -c`, `nu -c`, `elvish -c`, `xonsh -c`) is read as a POSIX script, which finds a command written plainly and not every form those languages have; such a call counts as one that could not be read in full. A rule that sets `on_opaque: ask` or `deny` goes one step further for its own command: when that command stands behind a program Ratchet does not know, as plain words (`mytool run npm install`) or as a script in quotes (`tmux new 'npm i'`, `ssh host 'npm i'`), the call is asked about or denied. The code given to an interpreter (`python -c "..."`, `node -e`) is read there in the same way, as quoted text and not as Python or JavaScript: the rule's program is found where the code names it in plain words (`os.system('npm install')`) and not where the code builds the name (`'n' + 'pm'`). A script file (`python build.py`, `bash build.sh`) and a command that a quoted script hides behind a second unknown program stay unread there too.
- **What cannot be read is allowed by default.** A line over 64 KiB, more than 4,096 commands on a line, a program name that is an expansion, or a hook that reaches its deadline is let through and recorded, so that a broken hook never stops work. Set `on_opaque: deny` (or `ask`) on a rule that matters to have such a call denied instead, and `fail_closed: true` to block when the hook itself fails.
- **Symbolic links.** Ratchet does not read guidance through, or write its files through, a link that leaves the repository. A link to another file of the repository is followed.
- **Output in CI.** A report quotes the repository. In GitHub Actions the text reports of `lint`, `test` and `check` are printed with workflow commands stopped, and control characters are shown, not sent. A `--json` or SARIF document is printed outside that pause, for the program that reads it, with `##[` written as `#\u0023[`: the same string to a JSON parser, and nothing to the runner. What any other command prints, and everything Ratchet writes to stderr (an argument error and an internal error too), has `##[` and a `::` at the start of a line spaced apart there. This covers what Ratchet itself prints: a hook that `ratchet git-hook` chains to writes its own output.
- **Releases.** Archives are built by `.github/workflows/release.yml` from a tag on `main` whose commit passed CI, with locked dependencies and actions pinned to a commit. `SHA256SUMS.txt` is checked by the installers and by `ratchet update`. That file comes from the same release as the archive, so it says a download is whole and not who built it. Each archive from 0.2.1 on also has a build provenance attestation, signed for this repository's release workflow at the tag. The installers and `ratchet update` have `gh` verify it when `gh` is installed and signed in, and do not install an archive that fails; without `gh`, or signed out, they install on the checksum and say that the provenance was not checked. To check an archive yourself: `gh attestation verify <archive> --repo itsthecsguy/ratchet`. `ratchet update --skip-attestation` and `RATCHET_SKIP_ATTESTATION=1` for the installers leave the step out.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub's **Security Advisories** ("Report a vulnerability" on the repository's **Security** tab).

Please include:
- A concise description of the issue and affected command, rule type, or harness
- Minimal reproduction steps (e.g., rule block + input command/path/diff)
- Expected vs. actual behavior

## Supported Versions

Only the latest release on `main` is actively supported with security fixes.
