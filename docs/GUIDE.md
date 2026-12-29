# Ratchet Guide & Reference

Deep-dive reference for writing rules, linting diagnostics, model testing, harness adapters, hook latency/exit discipline, and CI enforcement. For the quickstart overview see [README.md](../README.md); for the exact rule-block grammar see [SKILL-FORMAT.md](SKILL-FORMAT.md).

---

## Writing rules

A ` ```rule ` block defines one rule. Its id is `id:` if given, else the slug of the nearest heading above it. The sentence it came from is found automatically (the first sentence of the prose between the heading and the block) and is quoted back to the agent when the rule fires.

The body is `key: value` lines (not YAML): values are taken verbatim, keys may repeat (`bad:` twice = two examples), `key:` may be followed by `- item` lines, and `key: |` starts an indented multi-line value.

| `when:` | Checked | Keys | `ok:` / `bad:` are |
|---|---|---|---|
| `run` | before a shell command runs | `deny:` (`PROGRAM [SUBCOMMAND] [FLAG] [*]`, comma list), `pattern:` (regex), `unless:` (flags that let the command through), `on_branch:` (branch names or globs), `use:` (suggested replacement) | command lines |
| `write` | before a file is written | `deny:` (path globs), `pattern:` (optional regex matched against written content), `in:` and `except:` (path globs) | repo-relative paths |
| `read` | before a file is read (read tool or shell readers) | `deny:` (path globs), `in:` and `except:` (path globs) | repo-relative paths |
| `tool` | before an MCP or other tool call runs | `deny:` (tool name globs, e.g. `mcp__prod__*`), `pattern:` (optional regex on JSON arguments) | `<tool>` or `<tool> <json-args>` |
| `commit` (or `diff`) | on added lines or via an external command, when the agent finishes and in CI | `pattern:` (regex on added lines) or `command:` (shell command) with optional `timeout:` (seconds), `in:` and `except:` (path globs) | single lines of a file (for `pattern:`) |
| `finish` | when the agent finishes | `require:` (a test command) with optional `scoped:` (`yes`/`no`), `capture_exit:` (`yes`/`no`) and `max_blocks:` (1 to 5), or `command:` with optional `timeout:` (seconds); `after:` (globs of files whose change makes the last run stale); with `require:`, `before:` (commands that wait for the run, e.g. `git commit`) | traces: `edit src/a.js -> run pnpm test -> stop` (for `require:`) |

Common keys: `level` (`enforce`, `ask`, `warn`, `shadow`), `say`, `fix`, `ok`, `bad`, `id`, `reason`, `max_level`, `on_opaque` (`allow`, `ask`, `deny`), `fail_closed` (`true`/`false`), `locked` (`true`/`false`, for personal rules). `warn`, `ask`, and `enforce` require at least one `ok:` and one `bad:` example (except `command:` checks). A block containing `kind:` is parsed as a full `checks.yaml` rule in YAML (useful for diff checks such as append-only migrations).

Path globs are matched against paths from the repository root, which have no `/` at either end. Since 0.4.0 a `deny:` glob of a `write` or `read` rule, and an `in:` or `after:` glob, is read that way however it is written: one leading `/` is the root (`/migrations/**` is `migrations/**`) and a trailing `/` names a directory with everything below it (`migrations/` is `migrations/**`). Before, such a glob matched nothing, and lint said nothing. An `except:` glob is read as written, since reading it otherwise would let through what the rule denies today; `ratchet lint` reports one with a `/` at either end (W108), as it matches nothing.

### Scanned guidance paths (unified across all 9 harnesses)

`CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `AGENTS.md`, `AGENT.md`, `AGENTS.override.md`, `GEMINI.md`, `.gemini/GEMINI.md` (repo root and subdirectories), `.agents/AGENTS.md`, `.agent/AGENTS.md` (repo root), `.claude/rules/**/*.md`, `.agents/rules/**/*.md`, `.agent/rules/**/*.md`, `.cursor/rules/**/*.{md,mdc}`, `.cursorrules`, `.windsurf/rules/**/*.md`, `.windsurfrules`, `.clinerules`, `.clinerules/**/*.md`, `.amp/rules/**/*.md`, `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`, and every `SKILL.md` under `skills/**` and `.<harness>/skills/**` (including `.agents/skills` and `.agent/skills`).

A guidance file added during a session is enforced from the next hook call when it lands in a directory the plan cache watches: the root, the directories one level down, every directory that already holds a guidance file, then the directories two levels down that hold a package manifest (`package.json`, `Cargo.toml`, `go.mod` or `pyproject.toml`), then the other directories two levels down. That is 128 directories at most, taken in that order and by path within each group, and none with more than 1,024 entries. A file added anywhere else (deeper down, or in a monorepo with more packages than that, in a package past the 128th directory) is enforced once the plan is rebuilt: after an edit to any of its inputs, or any `ratchet` command that loads the plan ([SKILL-FORMAT.md](SKILL-FORMAT.md#6-plan-cache-no-markdown-on-the-hook-path) has the details).

### Personal rules for every repository (opt-in)

To keep rules you want everywhere in one place, list the files that hold them in `~/.config/ratchet/user-guidance` (one path per line, `~/` allowed):

```text
~/.agents/AGENTS.md
~/.claude/CLAUDE.md
```

Their ` ```rule ` blocks then load in every repository on this machine, after the repository's own rules. Hook messages cite them as `~/.agents/AGENTS.md:12`, and `ratchet promote`/`demote` edit that file (when it is a symlink, the file it points at; the link stays).

- A repository rule with the same id wins by default — unless the personal rule sets `locked: true`, in which case the personal rule takes precedence so an untrusted repository cannot weaken a personal safety guardrail. `ratchet status`, `sync`, `doctor`, `promote` and `demote` print a note naming any replaced or locked personal rule (`status --json` lists every note in `notes`), and hooks emit a once-per-session notice (`personal-rule-replaced` or `personal-rule-locked`).
- A mistake in a personal file (say, an unknown key) is a note, not an error: that rule is left out and the rest load.
- When two personal files define the same id, the first file listed wins and the other definition is a note.
- Scenario blocks in personal files are not loaded.
- `ratchet check` and `ratchet check --staged` apply personal rules, so a pre-commit hook can differ per machine. CI (`ratchet check --ci`) and `ratchet lint` never read them.
- `ratchet init` and `ratchet setup` ignore them when they decide whether a new repository already has rules, so they still propose. A proposed rule with the id of a personal rule is still added to the repository, where it wins. The same holds for `ratchet add <pack>` and `ratchet propose`, and `ratchet audit` audits only the repository's rules.
- Edits are picked up without a command where the repository already registers the hook the rule needs. A rule that needs a new hook (say, your first `when: write` rule in a repository that only has the shell hook) waits until `ratchet sync` or `ratchet status` runs there, or until the next Ratchet hook call there rewrites the hooks block; the harness applies it from the next session.
- The list is found through `$RATCHET_CONFIG_DIR`, `$XDG_CONFIG_HOME` or `$HOME`. When the hook process sees a list location or home directory other than the one the plan cache was built with, it rebuilds, so a changed or unset variable never leaves the old list in force.

Details: [SKILL-FORMAT.md section 5](SKILL-FORMAT.md#5-scanned-files-and-the-plan).

`.ratchet/checks.yaml` is optional and loaded alongside inline rule blocks. The agent never reads it, so a rule kept there is enforced by the hooks the same way and adds nothing to the prompt: useful with a small context window (a local model), where every always-loaded guidance line counts. The prose that explains the rule to the agent can then be as short as you like. See `examples/orders-service/.claude/skills/repo-conventions/SKILL.md` (rules omit `level:` so they default to `shadow` for safe benchmarking; add `level: enforce` or run `ratchet promote` to block) and `examples/ts-service/.ratchet/checks.yaml` for complete working examples.

---

## `ratchet lint [PATH...]` diagnostics

Flags: `--all`, `--json`, `--format text|json|sarif|github`, `--no-baseline`, `--strict` (warnings fail), `--root <DIR>` (check the paths of a guidance file that is in no git repository against `DIR`, for a workspace folder that holds several repositories), `--fix [--dry-run]` (deterministic safe fixes for W103/W105 case mismatches and E001 4-space indented fences), `--fix --rules [--dry-run]` (also inserts enforced ` ```rule ` blocks for enforceable `W102` claims, re-linted in memory before writing; a block that would fail lint is skipped and named). `--fix --rules --dry-run` prints each block it would write. Exit 1 on errors, 2 on a missing path or when `.ratchet/checks.yaml` itself is named (it is read with the guidance files; `ratchet test` runs its fixtures).

| Code | Meaning |
|---|---|
| `E001` | Block parse error, unknown key, scenario targeting a missing rule, or `rule` fence hidden by markdown nesting. |
| `E002` | Duplicate rule id across files and `.ratchet/checks.yaml`. |
| `E003` | A `bad:` example the rule does not catch. |
| `E004` | An `ok:` example the rule catches. |
| `E005` | Rule conflict: an `ok:` example or `fix:` command caught by another rule, or a `when: run` rule denying a `when: finish` test command. |
| `E006` | Malformed or invalid YAML frontmatter in a guidance/skill file (syntax error, invalid field type, or missing required frontmatter field). |
| `W101` | A rule missing an `ok:` or `bad:` example. |
| `W102` | Unchecked claim: normative sentence (`never`, `always`, `must`, `do not`, `required`; in Japanese `必ず`, `禁止`, `〜しない`, ..., in Turkish `asla`, `yasak`, `-ma`, ... — see SKILL-FORMAT) not covered by a rule. By default only **enforceable** claims are printed and prose/judgment claims are summarized (`--all` prints all; `--json` includes `"enforceable": true|false`). Silent under `Advice`/`Preferences`/`Guidelines`/`Style`/`Notes` headings and after `<!-- ratchet: advice -->`. |
| `W103` | Stale reference: backticked path whose directory exists and file does not, missing `package.json` script, or missing `Makefile` target. |
| `W104` | Rule with no scenario (only in files that have a scenario, or with `--strict`). |
| `W105` | Broken markdown link (`[label](path)`) or `@file` include pointing to a missing file. |
| `W106` | Cross-file or lockfile contradiction across 6 toolchain domains (`npm`/`pnpm`/`yarn`/`bun`, `uv`/`poetry`/`pip`/`pipenv`, `pytest`/`unittest`, `ruff`/`flake8`, `biome`/`eslint`, `vitest`/`jest`). |
| `W107` | Exact duplicate instruction paragraph across guidance files. Summary also estimates `~N always-loaded tokens`. |
| `W108` | Dead glob pattern: a frontmatter `globs:` / `paths:` / `applyTo:` pattern or ` ```rule ` scope glob that matches zero files in the repository. |
| `W109` | A skill's frontmatter `name` is not a valid skill name (lowercase letters, digits and single hyphens, at most 64 characters), or is not the name of the skill's directory (checked for a `SKILL.md` directly under a `skills/` directory). |
| `W110` | The guidance tells the agent to run a command that one of the repository's own `level: enforce` rules denies (``To cut a release, run `npm publish` `` next to `deny: npm publish *`). One warning per file and rule. |
| `W111` | A rule whose check this build does not evaluate (`check: { ast }`): no hook and no `ratchet check` runs it, and the instruction it is from is not enforced. Reported at the block, or against `.ratchet/checks.yaml` for a rule kept there. |
| `W112` | A skill's `allowed-tools` has a `Bash(...)` entry for a command that one of the repository's own `level: enforce` rules denies (`Bash(npm publish:*)` next to `deny: npm publish *`). The harness would not ask about the command and the hook stops it all the same. One warning per file and rule. Since 0.3.0. |
| `W113` | Two skills of one project have the same `name` and different text (`.claude/skills/release/SKILL.md` and `.agents/skills/release/SKILL.md`), so each harness follows its own version. Copies with the same text, and links, are not reported. Since 0.3.0. |

The last line counts the rules: `8 rules (6 in .ratchet/checks.yaml), 4 examples run, ...` when some of them are kept in `.ratchet/checks.yaml` (`summary.checks_file_rules` in `--json`; `summary.rules` stays the count of rule blocks).

### Output formats

- `--format text` (the default) and `--format json` (the same as `--json`).
- `--format github` prints the text report and then one workflow command per finding (`::warning file=AGENTS.md,line=12,col=3,title=ratchet W103::...`), which GitHub shows on that line of the pull request. GitHub shows ten annotations of a level per step, so past ten the tenth says how many more are in the log. `ratchet ci init` writes a workflow that uses it. The text report quotes the files it read, and a GitHub Actions runner acts on any output line that looks like a workflow command, so the report is printed between `::stop-commands::<token>` and `::<token>::` (a token drawn for each run) and only the annotations stand outside it. Plain `ratchet lint`, `ratchet test` and `ratchet check` print their text report the same way when `GITHUB_ACTIONS=true`. `--format json`, `--format sarif` and every `--json` document are for a program to read, so they are printed outside that pause; the one sequence the runner acts on inside a string, `##[`, is written `#\u0023[`, which a JSON parser reads as the same text. What the other commands print (`ratchet status`, `ratchet doctor`), and every note on stderr, has `##[` and a `::` at the start of a line spaced apart when `GITHUB_ACTIONS=true`.
- `--format sarif` prints a SARIF 2.1.0 document for GitHub code scanning (`github/codeql-action/upload-sarif`) or any other SARIF reader. Each result has a fingerprint made of the file, the code and the message, not the line, so an alert survives edits above it.
- `--fix` prints text or JSON only.

### Baseline: fail only on new warnings

`ratchet baseline` writes `.ratchet/lint-baseline.json`, the warnings `ratchet lint --strict` reports today. Commit it. From then on lint holds those warnings back (`14 known warnings in .ratchet/lint-baseline.json not shown; pass --no-baseline to list.`) and `--strict` fails only on a warning that is not in the file.

- An entry is a file, a code and a message, never a line or a column. A paragraph added above a known warning does not make it a new one; a second warning with the same message in the same file does.
- Errors are never recorded.
- When a recorded warning no longer fires, lint says so (`Fixed: 1 warning ... no longer fires`) and `ratchet baseline --prune` drops it. `--prune` never adds an entry.
- Running `ratchet baseline` again adds what is new. `ratchet check --ci` compares the baseline of the base commit with the head's and reports entries that were added without a reason as a weakening; `ratchet baseline --reason "..."` records one.
- A recorded claim can still become a rule: `ratchet lint --fix --rules` works on recorded warnings too.

### Leaving directories out: `.ratchet/ignore`

A repository that keeps example projects or vendored skills has guidance files that are not guidance for work on the repository itself. List them in `.ratchet/ignore`, one directory or file per line, relative to the repository root, with `#` comments:

```text
# Example projects are fixtures, not this repository's rules.
examples/
vendor/skills/
```

- A listed path gives the plan no rules: the hooks pick the change up on the next call, with no command in between.
- A bare `ratchet lint`, and a walk that starts above a listed path, skip it. Naming the path (`ratchet lint examples/demo`) still lints it.
- It is a list of paths, not of patterns. A line with `*`, `?`, `[`, `!` or `..` leaves nothing out, and `ratchet lint` says which line.
- `ratchet status` lists the guidance files it leaves out, and `ratchet check --ci` reads the file as it was at the base commit, so ignoring a directory shows up there as its rules being removed.

---

## `ratchet test --models <spec,...>`

`ratchet test` runs every rule's inline `ok:`/`bad:` fixtures. `ratchet test --list-models [--json]` lists built-in and custom harnesses, aliases, and CLI availability on `PATH`. With `--models`, Ratchet runs each ` ```scenario ` block in an isolated temp copy of the repo against real headless agent CLIs.

| Spec | Starts |
|---|---|
| `claude[:<model-id>][@effort]` | Claude Code, headless |
| `agy[:<model-id>]` | Antigravity CLI, headless |
| `codex[:<model-id>][@effort]` | OpenAI Codex CLI, headless |
| `cursor[:<model-id>]` | Cursor CLI (`cursor-agent` / `agent`), headless |
| `gemini[:<model-id>]` | Gemini CLI, headless |
| `amp[:<model-id\|smart\|rush>]` | Amp CLI, headless |
| `copilot[:<model-id>]` | GitHub Copilot CLI, headless |
| `opencode[:<provider/model>]` | OpenCode CLI, headless |
| `cmd:<executable>` | Local program in place of an agent (for offline tests) |
| Built-in harnesses & aliases | Harnesses: `claude`, `agy`, `codex`, `cursor`, `gemini`, `amp`, `copilot`, `opencode`; aliases: `opus`, `sonnet`, `haiku`, `neon`, `flash`, `pro`, `gpt5`, `amp-rush` (run `ratchet test --list-models` for the full catalog) |

### Custom models & drivers (`.ratchet/models.yaml`)

Define repo-scoped aliases and custom CLI drivers in `.ratchet/models.yaml` (highest precedence) or `~/.config/ratchet/models.yaml`:

```yaml
aliases:
  my-gpt: codex:gpt-5.4@high
  local-qwen: ollama-agent:qwen3-coder:32b
drivers:
  ollama-agent:
    program: my-agent
    args: ["--model", "{model}", "--prompt", "{task}"]
    args_no_model: ["--prompt", "{task}"]
    hook_target: none # or claude|antigravity|codex|cursor|gemini|amp|copilot|opencode|windsurf
    stream_format: jsonl
    env:
      OLLAMA_HOST: "http://localhost:11434"
```

Flags: `--list-models`, `--runs N` (default 3), `--rule ID`, `--scenario NAME`, `--enforce` (runs both prose-only and enforced arms, reporting `0/3 -> 3/3`), `--jobs J` (default 2), `--timeout SECONDS` (default 600), `--keep`, `--json`.

---

## Enforcement & Hook Internals

### Measured latency

One short-lived process runs per hook call. Compiled rules are cached in `$XDG_STATE_HOME/ratchet/<repo-id>/` and validated with one `stat` per input file (release build, Linux):

| Path | Call | Median / Mean |
|---|---|---|
| Claude Code | allowed (`pnpm add zod`) | **1.79 ms** median (`2.32 ms` cold-bench mean) |
| Claude Code | denied (`npm install zod`) | **2.36 ms** mean |
| Antigravity | allowed / denied | **2.28 ms** / **1.96 ms** mean |
| `ratchet try` | dry-run command check | **2.13 ms** median |
| `ratchet lint` | `vercel/next.js` (35,492 files, 42 guidance files) | **36.1 ms** median |

### Slow-hook latency observability

Hooks that finish and yet are slow (`PreToolUse` > 50 ms, `SessionStart` > 100 ms, `PostToolUse` / `PostToolUseFailure` > 250 ms, `Stop` > 500 ms; scaled by `RATCHET_DEADLINE_SCALE`), or `check: { command }` rules exceeding `min(timeout_secs * 500 ms, 1000 ms)`, record a `slow_hook` event with `duration_ms` in `events.jsonl`.

- **`ratchet doctor`** and **`ratchet status`** surface recent slow hooks (and `ratchet doctor --json` includes them under `"slow_hooks"`).
- **`RATCHET_SLOW_HOOK_MS`**: set to a positive integer (milliseconds, capped at `60000`) to override the slow-hook threshold explicitly, or set to `0` / `off` to disable slow-hook recording.

### Exit discipline & fail-open guarantees

- Internal error, malformed stdin, or watchdog overrun: exit 0, no output, logged locally (`ratchet doctor` surfaces it). Three internal errors in a session trip a circuit breaker. A call that ran out of time, or that `git` gave no answer for, is let through and logged the same way and does not count toward the breaker (since 0.8.2): the next call is checked as usual. A decision that comes after the deadline, and a call denied unevaluated at the deadline (`on_opaque: deny`, `fail_closed: true`, below), are logged as slow hooks instead.
- Deny: structured JSON on exit 0 (≤ 600 bytes of reason) containing blocked action, rule ID, verbatim quote, concrete `fix:`, and `ratchet wrong <id>`. Repeat denies of the same `(rule_id, action)` in a session escalate (`Blocked again (attempt #N)... Do not retry`) to break agent retry loops.
- Finish block: exit 2 with stderr reason (≤ 1,500 bytes), at most once per session for unchanged scoped file content, never when `stop_hook_active` is set, and never when a turn ends with a question. A `require:` rule with `max_blocks: N` (1 to 5, default 1) may block up to N times for unchanged scoped content, `stop_hook_active` or not, and still never when the turn ends with a question; after the Nth block the turn ends with a line saying the rule is still open. In a turn that its blocks keep going it blocks N times at most, whatever the agent edits in between. The places where one rule is broken stand together, below its message.
- A `command:` check at `warn` or `ask` shows its line once per session. While the session's changes and the commit it is on stay as they were at the last `Stop`, `Stop` does not wait for that command again; the next change or commit runs it. `enforce` checks, and every check in a plan with a `fail_closed` rule, are not left out this way.
- `RATCHET=0` exits before reading stdin; files modified before session start are never blamed on the agent.
- Stop measures the session's changes from the commit it started on. When the branch moves to other commits during the session (a rebase onto upstream, a pull, a branch switch), it measures from the new `HEAD` and says so once; a commit the session rewrote itself (`git commit --amend`, `git reset --soft` and a new commit) does not move it. That is read from `HEAD`'s reflog in the worktree: only `commit`, `commit --amend`, `reset` and a checkout that stays on the same commit since the session's commit count as a rewrite, with every new commit made by one of those commits. Anything else (a rebase, a merge, a cherry-pick, a switch to another commit, a reflog that does not reach the session's commit) moves it, as in 0.3.0. With more than 200 changed files of the session's own (files older than the session do not count), Stop skips the artifact (`when: commit`) rules and says so once; the `when: finish` rules are still decided.
- A shell call the hook cannot read is *opaque*: a command line over 64 KiB, more than 4,096 commands of one kind on it (typed on the line; run by a launcher or a nested script; read again from a here-document, a piped text or a loop's list), more than 64 variable assignments carried from one command to the next, a launcher chain more than 16 deep, a quote, a group or a here-document that is never closed, an operator among the elements of an array (`a=(b && c)`), a program name that is an expansion (`$cmd install`), a script given to a shell whose language Ratchet does not parse (`fish -c`, `csh -c`, `nu -c`), a path a command writes or reads held in a variable the line sets to a command's output (`for f in $(ls); do rm "$f"; done`), a path a command writes or reads through a link made earlier on the line (`ln -s .env a && cat a`; a link already on disk is followed), an alias defined on the line (`alias n=npm`), an encoded PowerShell command (`pwsh -EncodedCommand ...`), a script piped into a shell (`curl ... | sh`, `echo ... | sh`). The default lets it through and records a deferral. A rule with `on_opaque: ask` or `on_opaque: deny` makes every such call ask or deny instead. Since 0.4.0 a fixed text piped into a shell (`echo 'npm i' | sh`, `printf` of one plain format, `cat` of a here-document) is also read for the commands in it, and the call stays opaque.
- A rule that sets `on_opaque: ask` or `deny` is also strict about its own command behind a program Ratchet does not know. With `deny: npm *` and `on_opaque: deny`, `mytool run npm install` is denied: the words from `npm` on are a command the rule matches, and `mytool` is not a launcher Ratchet reads through. This applies to that rule only, not to the other rules of the plan. A program that is given words and does not run them is not stopped: `which npm`, `grep npm package.json`, `rg npm src/`, `fd npm`, `ls node_modules/.bin/npm`, `echo`, `cat` and their kind, and the `git` subcommands that take paths and revisions (`git grep npm`, `git checkout npm`, `git commit -m npm`). `rg --pre` and `fd -x` do run a command and are read as such. `npm --version` is not stopped behind anything. A program that takes the name as an argument is: `brew install npm` is denied by that rule, and `ratchet approve` lets it through once. Text in quotes behind such a program is read as a script, and the rule is asked about the commands in it: `tmux new 'npm install'`, `ssh host 'cd app && npm ci'`, `docker exec web sh -c 'npm install'` and `mytool --run='npm install'` are denied, and so are the value of a `name=value` word and a git alias that starts with `!` (`mytool X='npm i'`, `git -c alias.p='!npm i' p`, `git config alias.x '!npm'`), also where git takes that config from the environment (`GIT_CONFIG_COUNT` with `GIT_CONFIG_KEY_<n>` and `GIT_CONFIG_VALUE_<n>`, `GIT_CONFIG_PARAMETERS`, `--config-env`). The words of a command in that text are not read a second time, so `--note 'we moved from npm to pnpm'` is let through; text the lexer cannot read in full (thousands of commands, an unbalanced quote, a `case`) is read word by word, and there the program anywhere in it counts. Let through as well is the text of `git commit -m`, `gh pr create --body` and `gh issue comment --body`, which only take words, the data that `gh api -f` / `-F`, `curl -d` / `--data*` / `-F` / `--json` send, and the words of `kubectl annotate` and `kubectl label`. `ratchet try` shows the same answer.
- The same goes for a call the hook cannot finish in time. `on_opaque: deny` on any rule denies a call (any `PreToolUse`: a command, a write, a read, a tool) when the hook reaches its deadline or the payload is too large to read; without it the call is allowed, as above. `fail_closed: true` does this for every blocking event, `Stop` included; a turn that such a block keeps going may end when the next `Stop` gets no answer either.

### Shell command parsing

Handles compound commands (`&&`, `||`, `;`, `|`), env-var prefixes, `sh -c` / `bash -c` recursion, command and process substitutions (also in the elements of an array), basename matching (`/usr/bin/npm`), and flags in any position (`git commit -m x --no-verify`, `git commit -nm x`). For `rm`, `git clean` and `git rm`, a flag that is a cluster of switches stands for each of them: `deny: git clean -fd` also stops `git clean -df`, `-f -d`, `--force -d`, `--fo -d` (git takes a long option by any start no other option has) and `-fdx` (and the dry run `-fdn`), and `git -c clean.requireForce=false clean -d`, which needs no `-f`; for any other command a flag of several letters after one dash (`go test -race`) is matched as written. Option values (`git commit -mnew`, `-uno`, `-Cnotes`, `-m -n`) are never misread as flags; `pattern:` matches ignore quoted whitespace strings and `echo`/`printf`; `--help`/`--version` of the program itself are exempt for program-only rules (not a `--help` after `--`, as in `cargo run -- --help`, which runs the program).

**What a `when: read` rule covers.** The harness's read tool, Claude Code's `Grep` tool for the file its `path` names, and in the shell: `cat`, `tac`, `nl`, `head`, `tail`, `less`, `more`, `bat`, `grep` / `egrep` / `fgrep` / `rg` / `ag` / `ack`, `sed`, `awk`, `cut`, `sort`, `uniq`, `wc`, `strings`, `xxd`, `od`, `hexdump`, `base64`, `diff`, `cmp`, `jq`, `yq`, `source` / `.`, the sources of `cp` / `scp` / `rsync`, `dd if=`, and any command reading `< file`. A search pattern, a script or a filter is not a file (`grep .env README.md` reads only `README.md`), and neither is a flag's value unless the flag names a file to read (`grep -f patterns.txt`). A file named through a variable the line sets is judged as the variable's values too (`F=.env; cat "$F"`; see below). Each path is judged as typed and as resolved through symlinks, within the budget of one call (below, under write rules). The hook reads the text of the line: it does not run the shell. So these are not followed: a wildcard or braces that the shell would expand to a protected name (`cat .e*`, `cat {.env,x}`; `cat .env*` is caught because the text itself matches), arguments arriving on a pipe (`echo .env | xargs cat`), a recursive search over a directory (`grep -r KEY .`, and the `Grep` tool with a directory or no `path`, even when its `glob` names the protected file: `glob: .env` reads `.env` and every `.env` below), an interpreter (`python -c "open('.env')"`), `git show` / `git diff`, and any program not listed. A read rule narrows what an agent stumbles into; it is not a sandbox.

**What a `when: write` rule covers.** The harness's write and edit tools, and in the shell: output redirects (`>`, `>>`, `>|`, `&>`, `<>`), `tee`, `sed -i`, `perl -pi -e` and `ruby -i -e`, `cp`, `mv`, `ln`, `install`, `touch`, `truncate`, `rm`, `unlink`, `dd of=`, `curl -o` / `-O`, `wget` and `wget -O` (not `wget --spider` without `-r`, `-m` or `-p`, which saves nothing), `find <dir> -delete` and `find <dir> -exec rm` (also `find . -delete` after a `cd`), and the paths named by `git rm`, `git mv`, `git restore` (not `git rm --cached` or `git restore --staged`, which change only the index), `git clean` and `git checkout <commit> -- <paths>` (also behind `git -C <dir>`), and the files of a Codex patch run from the shell as `apply_patch` (the patch as its argument, a here-document, or a fixed text piped into it: `cat <<'EOF' | apply_patch`, `printf '%s' '...' | apply_patch`; a patch it reads from a file or from another command is opaque, and so is any patch piped into a group or subshell it runs in, `printf '%s' '...' | { apply_patch; }`). Each path is judged as typed and as resolved through symlinks. A link loop resolves to nothing, as for the kernel, and is walked once per call. The paths of one call are resolved within a budget of filesystem calls (about 16,000, fewer for paths more than 32 directories deep) and of time: the hook stops resolving 40 ms into its 100 ms deadline (both stretched by `RATCHET_DEADLINE_SCALE`), looking at the clock once every 256 filesystem calls, so a call that makes fewer is never cut short. A line that needs more (thousands of paths, or many of them each through a link of its own), or a write or read tool's path that does, is answered as a whole at the level of its strongest write or read rule: denied under an enforced one. A line of some thousands of plain paths may reach the time on a slow or busy machine and not on a fast one. `ratchet try` and `ratchet approve` keep to the budget of filesystem calls only, so that they give the same answer on every run: such a line can pass `try` and still be denied by the hook.

A command that takes a whole directory is a write to what is beneath it, as far as the rule names the directory: with `deny: db/migrations/**`, `rm -r db`, `mv db old`, `git rm -r db/migrations` and `find db -delete` are stopped, and so is `cp -r new db/migrations`. A glob that takes every file of a directory wherever it is (`deny: **/migrations/**`) is reached by removing such a directory (`rm -rf apps/web/migrations`), and not by removing one above it (`rm -rf apps/web`): Ratchet does not list a directory to see what it holds. A glob that starts with a wildcard and names a file names no directory either: `deny: **/SKILL.md` stops `rm skills/a/SKILL.md` and not `rm -rf skills`. Add the directory to the rule (`deny: **/SKILL.md, skills/**`) where that matters.

**A `cd` earlier on the line is followed** (since 0.3.0), for write and read rules alike. `cd migrations && rm 001.sql` is a write to `migrations/001.sql`, and `cd apps/web && rm migrations/001.sql` is one to `apps/web/migrations/001.sql`. This goes through `pushd` / `popd`, subshells (`( cd a && ... )`, which move nothing outside the parentheses), `sh -c '...'` and `eval '...'`. The directory a launcher starts its command in is followed as well (`env -C dir`, `sudo -D dir`, `run0 --chdir dir`, since 0.4.0; `env` and `sudo` take a long option by any start no other option has, `env --ch dir`): the command is judged from there and from where the launcher runs. A `cd` is taken to have worked only for the commands joined to it by `&&`, or after `cd dir || exit 1`. After `cd dir; cmd` or a `cd` on a line of its own, the shell is in `dir` or, if the `cd` failed, where it was, so the path is judged from both: `cd nowhere; rm migrations/001.sql` is stopped, and `cd apps/web; rm migrations/001.sql` is too. Join the commands with `&&` to say that the second one depends on the first.

A `cd` whose directory the line does not spell out is not followed: `cd "$DIR"`, `cd -`, `cd ~`, `cd` with a wildcard, `popd` with nothing pushed, a `cd` while `CDPATH` is set, `eval "$SETUP"`, and a `cd` inside a sourced file or a function defined elsewhere. A relative path after one is judged from the directory the line started in, which is a guess. A write rule that sets `on_opaque: ask` or `deny` asks about or denies such a write instead (`cd "$DIR" && rm 001.sql`); a line that writes nothing, or names its files from the root (`/tmp/out.log`), is not affected.

**A variable the line sets is followed too** (since 0.4.0), for write and read rules alike. A path held in a loop variable is judged as each word of the loop's list as well as typed: `for f in migrations/*.sql; do sed -i 's/a/b/' "$f"; done` is a write to `migrations/*.sql`, and `for f in .env; do cat "$f"; done` reads `.env`. So is a path held in a variable assigned earlier on the line (`F=.env; echo x > "$F"`, also with `export`, `declare`, `local`, `readonly` or `typeset`), also through a trim such as `"${f%.ts}.js"`. A value is worked out where it is assigned, as the shell does (`D=db; F=$D/x; D=src` gives `F` the value `db/x`). So that no path read before is missed, the value as typed is also read where the path is (`src/x` here), which can add a finding and never removes one. `F+=x` adds to the value, up to 64 values a variable (past that, a path through it is opaque). A line has the paths its variables name worked out for up to 4,096 paths and 128 KiB of their text, and has as much again for the values its assignments take and the files it reads through variables; past either, the call is opaque. When such a variable holds a command's output (`for f in $(ls)`, `f=$(cmd)`) or what a command reads or prints into it (`read f`, `mapfile f`, `printf -v f`), the call is opaque and `on_opaque` decides; `$(mktemp)` with no template is taken to be outside the repository. A variable the line does not set (`"$HOME/x"`, `"$D/002.sql"`) is judged as typed.

Not followed by a write rule: a wildcard or braces the shell would expand (`rm migrations/*.sql` is caught because the text itself matches `migrations/**`; `rm mig*/001.sql` is not), a `find` narrowed by a test (`find . -name '*.sql' -delete`), the one operand of `git checkout <name>` (a branch or a file; with `--ours` or `--theirs` it is a file and is followed), what `git` rewrites without naming it (`git checkout <branch>`, `git reset --hard`, `git stash pop`, `git apply`, `git checkout -- .`), `patch`, `rsync`, `tar` and `unzip`, an interpreter (`python -c "open('x', 'w')"`), a script file, and any program not listed. A write rule stops the ways an agent usually changes a file; it is not a sandbox.

### `when: finish` test-run freshness

A test run counts when it has finished. One started in the background, or moved there by the harness at its timeout, has no result the hook could read. For a slow suite, have the agent run it in the foreground with a longer timeout.

A file that is moved counts as a change in the folder it left as well as in the one it is in now (since 0.8.3), for `after:` globs and for the `in:` globs of a `command:` rule.

The hook that records a test run and the check at the finish wait up to 4 seconds for `git` to tell what changed (since 0.8.3), which it needs in a very large repository or after a very large change. A change whose patch is over 64 MiB is told in parts: finish rules are decided as usual, and so are rules about lines, except for a file whose own patch is that large. Then one line says that its lines were skipped, and CI checks them.

A `command:` rule gets 10 seconds at the finish, or its `timeout:` up to 60. All of them together get up to 120 seconds, one after the other, and the harness is told to wait that long (since 0.8.3; `ratchet check` allows each one 300 seconds). One that runs out of time is logged and does not block, unless a rule of the plan is `fail_closed`.

Where exit status is visible, it decides. When a test run is piped (`pnpm test 2>&1 | tail -15`) or masked (`|| true`, `; true`, `&`, or a `trap` on the line, whose action can set the status the line ends with), Ratchet inspects the last 64 KiB of output for explicit pass summaries (`node:test`, `jest`, `vitest`, `mocha`, `pytest`, `cargo test`, `go test`) with zero failure markers. A status the line prints right after the run decides too (`cargo test > log 2>&1; echo "exit=$?"`): 0 is a pass unless the output shows a failure, anything else is a failed run. It counts only when the `echo` follows the run directly after `;` or a line break, has a text before `$?` that is in the output once, and is not redirected or piped, when no pipe, `!`, `&` or `trap` stands between the run and its status, and when the two stand on the line itself: not in `( ... )`, `{ ...; }`, `$( ... )` or `sh -c '...'`, whose output may go elsewhere, and not after `exec`, `alias` or `exit 0`. Scoped test runs (`-t`, `--test-name-pattern`, path filter, `cargo test -- --ignored`, `cargo test --examples`, `go test -skip`, `cargo test --manifest-path` with another manifest, and a run after a `cd` to a directory other than the repository root or where the command line started) do not count unless `scoped: yes`. A run that only builds or lists the tests or prints something else (`cargo test --no-run`, `cargo test -- --list`, `cargo test -- --help`, `pytest --collect-only`, `pytest --markers`, `jest --listTests`, `go test -list`, `go test -c`, `go test -n`) is no run, and neither is one after `git stash` on the same line (until `git stash pop`) or on a line that defines a function or alias named after the test program.

A `require:` rule takes two more keys. `max_blocks: N` (1 to 5) lets it block the finish up to N times for the same changes (see Exit discipline above). `capture_exit: yes` makes Ratchet read the exit status of the test run under Codex, which does not report it: the test call is rewritten, the agent sees the wrapped command, and Codex's own approval still applies to it (see the Codex notes below).

A flag in the required command is part of the family: `require: go test -race` is met by `go test -race ./...` and by `go test ./... -race`, and not by `go test ./...`. The flag may stand anywhere after the subcommand and before `--`; a value the family gives it must follow it (`--fail-on warning` or `--fail-on=warning`).

**`before:` holds a command back until the tests have passed** (since 0.6.0). A finish rule speaks up when the agent stops, which is after it has committed. With `before:` the same rule also stops the command:

```text
when: finish
require: cargo test
after: src/**
before: git commit, gh pr create
```

`git commit` is denied (or asked about, or warned about, by the rule's level) while a file under `src/` that the session changed has no passing `cargo test` after it, and goes through once there is one. Nothing is held back when the session changed no such file. `cargo test && git commit -m x` goes through as well, since the line itself stops when the tests fail; `cargo test; git commit -m x` and `cargo test | tail && git commit -m x` do not.

- An item is `PROGRAM [WORD]... [FLAG]...`: `git commit`, `git push --force`, `gh pr create`. Every word and flag has to be there. Unlike a `deny:` list, the items need not have the same shape.
- The rule still blocks the finish as before.
- A command in another repository (`git -C ../other commit`) is not held back.
- The comparison starts `git`, which an ordinary hook call does not: about 4 ms in a repository of 300 files and 100 ms in one of 30,000, on the held commands only. When the changes cannot be read in time (about 0.6 s), the command goes through, `ratchet log` says "not held back", and Stop still asks; with `fail_closed: true` it is denied instead.
- `ratchet try 'git commit -m x'` has no session to look at, so it says what the command would wait for.
- `ratchet approve '<command>'` lets one through.

### `when: run` on a branch, and with an exception

**`on_branch:`** (since 0.6.0) limits a run rule to commands that act on a branch it names. `deny: git commit` with `on_branch: main, release/*` stops a commit while `main` is checked out and no other. `*` stands for any characters but `/`, `**` for any at all.

- The branch is the one checked out where the command runs, so `git -C ../wt commit`, `cd ../wt && git commit` and linked worktrees are judged by their own.
- A switch earlier on the line counts, and is taken to succeed: `git switch -c fix/a && git commit -m x` goes through on `main`, and `git switch main && git commit -m x` is stopped on `fix/a`. So does a rename of the branch (`git branch -M main`, since 0.8.0).
- A line that makes a branch when one is in the way (`topic`, or `topic/a` for `topic`), or renames one, may go on under the old name: a later command is then judged by both names, and by the new one alone where `&&` lets it run only after the branch was made or renamed (since 0.8.0).
- The rule does not apply on a detached `HEAD`, in a repository with no commit yet, outside a repository, or where the directory is not spelled out (`git -C "$DIR" commit`) or the repository is named by `--git-dir` or `GIT_DIR`.
- It is about the branch that is checked out, not one the command names. For "never push to `main`" use a `pattern:` on the target too; `ratchet init` writes both rules.
- An `ok:` or `bad:` example is matched as if the branch were one of those named. `ratchet audit` cannot know which branch a past command ran on: it leaves these rules out and names them under "Not judged".

**`unless:`** (since 0.6.0) lists flags that let a command through. `deny: git commit` with `unless: -s, --signoff` stops a commit that is not signed off. A flag is found as `deny:` finds one, in a cluster too (`-asm x`), and not where it is another option's value (`-m -s`). One of the flags is enough.

### Harness-specific notes

- **Antigravity**: No argument filter on `run_command`; PreToolUse fails closed on non-JSON/non-zero output (Ratchet exits 0 silently on allow/error); PostToolUse reads `Command exited with code N.` from the step's `output.txt`.
- **Claude Code on Windows**: shell commands arrive through the `PowerShell` tool as well as `Bash`, so every shell handler is registered under both names. A PowerShell command is read by the same lexer as a Bash command. Forms only PowerShell has are not all followed: a `.\` relative path (`Get-Content .\.env`), an alias (`gc`, `type`, `iex`), a program named in other letter case (`NPM install`), a backtick-escaped quote. To keep an agent on `Bash`, turn the tool off with a `when: tool` rule whose `deny:` is `PowerShell`.
- **Codex CLI**: Approve repo hooks via `/hooks` on first run. Codex runs `PostToolUse` after a failing command too, and for a shell call the payload is the output text with no exit status (Codex 0.174; a long output has its middle left out, the end is whole). A test run reported that way is decided by its output, as a piped run is: a complete passing summary counts, a failure marker is a failed run, and anything else proves nothing (the finish block says so). A reported exit status (`exit_code` at the top level, in `tool_response`, or in `tool_response.metadata`) decides on its own. A shell call is judged from the directory it runs in: Codex 0.177 sends that directory as the event's `cwd`. If the tool input also specifies `workdir` or `working_directory`, Ratchet treats it as a literal path and checks the command from both directories. A denial from either check blocks the call.

  A `require:` rule with `capture_exit: yes` (Unix only) gets the exit status itself. Ratchet answers `PreToolUse` for a `Bash` call that the rule recognises as its test run with `permissionDecision: "allow"` and an `updatedInput` that wraps the command: it runs in a subshell through `eval`, and its exit status is printed on a last line bound to the session, the tool call and the command. The rewrite is recorded in the session, and `PostToolUse` takes the status from that last line only for a call it recorded while the plan has the key; it removes the wrapper, so rules and records see the command the agent wrote. Any other call is decided as without the key. The line is no secret: the command can read the wrapper's script and print the line itself. So a status of 0 does not outweigh a failure summary in the output, and a line that sets a trap (`trap 'exit 0' EXIT`) is decided by its output, as without the key. The agent sees the wrapped command, and Codex's own approval (exec policy, approval policy, permission profile) still applies to it: the `allow` approves nothing, and a command that was approved by its prefix may be asked about again. A call that a rule denies or warns about is never rewritten, nor is an argv array, a call without a tool call id, or a call from an async handler. The wrapper is POSIX shell syntax (a subshell, `eval`, `$?`, `printf`). Without the key, and on Windows, nothing changes.
- **After an upgrade**: local hooks written by an older version of Ratchet are brought up to date by the first hook of each harness (it says so once, unless that hook is an `--async` one, which cannot speak), and by `ratchet status` and `ratchet doctor --fix`. Committed `--shared` hooks are a team's file and are not rewritten that way: `ratchet doctor` and `ratchet status` say when another version wrote them, and `ratchet sync --shared` rewrites them for you to commit.
- **OpenCode & Windsurf**: Enforce pre/post tool calls natively; finish/commit rules are checked via `ratchet check` and CI because neither exposes a synchronous stop-blocking hook yet. Windsurf has no event for the start of a session either: its first prompt stands in for it (since 0.8.3), so that what changed before is not taken for the agent's. The text of the prompt is neither used nor kept.
- **OpenCode versions**: the plugin serves OpenCode 2 and OpenCode 1 from 1.3.4 on. OpenCode 2 does not load the plugin that Ratchet 0.8.1 and earlier wrote, and an OpenCode 1 before 1.3.4 may fail to start with the new one, so after the upgrade run `ratchet sync` in each repository and start a new session. `ratchet doctor` says when the file is an old one.

---

## Pre-commit, CI & Anti-Weakening

- **`ratchet git-hook install`** adds a non-destructive pre-commit block running `ratchet check --staged`, plus `ratchet lint` whenever a guidance file or `.ratchet/checks.yaml` is staged (blocking only on errors `E001`–`E006`). A hook that is there keeps its lines and its exit status: when the command before the block fails, the commit stops and the hook says so; one in another language than shell is left as it is, with an error.
- **`pre-commit` / `prek` (`.pre-commit-hooks.yaml`)**: projects using [`pre-commit`](https://pre-commit.com) or [`prek`](https://github.com/j178/prek) can reference Ratchet directly by release tag with `ratchet-check` (defaults to `--staged`, configurable via `args`) and `ratchet-lint` (configurable via `args`, e.g. `--strict`):
  ```yaml
  repos:
    - repo: https://github.com/itsthecsguy/ratchet
      rev: v0.8.3
      hooks:
        - id: ratchet-check
          args: [--staged]
        - id: ratchet-lint
          args: [--strict]
  ```
  The framework builds these two from source the first time it runs them on a machine, and again after each change of `rev`. That takes minutes, a Rust toolchain and the network. Where Ratchet is installed already, name `ratchet-check-installed` and `ratchet-lint-installed` instead (from 0.8.1 on): they take the same `args`, run the `ratchet` on `PATH`, and have nothing to build. The version is then the installed one, which may be newer than `rev`. With no `ratchet` on `PATH`, or one older than `rev`, they fail and say so, so everybody who commits and the CI job that runs the hooks need it installed. They need `sh` on `PATH` too, and are tested on Linux and macOS only.
- **`ratchet ci init`** generates `.github/workflows/ratchet.yml` (`fetch-depth: 2`, `lint`, `test`, `ci fetch`, `check --ci`). Its checkout sets `persist-credentials: false`, so the job's token is not left in the workspace's git config, and `check --ci` never fetches. The checkout brings the merge commit of the pull request with its parents, not the whole history. Where a rule already runs a command (`check: { command }`), the workflow has `fetch-depth: 0` and no `ci fetch` step instead: the command may read the history. The workflow installs the release of the `ratchet` that wrote it (`RATCHET_VERSION`, and the installer from that tag); edit that one line to move to a newer release. A connection that stalls or drops does not hold the job: a download goes on from where it stopped or fails, and the Install step ends after 10 minutes. It installs into the job's temporary directory on every run, whatever `ratchet` the runner already has, and gives the job's token (`GH_TOKEN`, with `attestations: read`) to the `ci fetch` step, for the GitHub server only and past the credential helpers of the runner, and to the Install step so that `gh` verifies the build provenance of the archive. `RATCHET_REQUIRE_ATTESTATION=1` (both installers and `ratchet update` read it) makes an install whose provenance could not be verified fail instead of going on with the checksum alone: no `gh`, `gh` signed out, or GitHub unreachable fails the step. To go on with the checksum alone (an attestation outage, a self-hosted runner without `gh`, GitHub Enterprise Server), replace the `RATCHET_REQUIRE_ATTESTATION` line with `RATCHET_SKIP_ATTESTATION: "1"`. Removing the line alone is not enough while `GH_TOKEN` is set: `gh` is then signed in, and an installer stops on every answer of `gh` but a verified archive or "not signed in". A workflow written before 0.4.0 has no token and checks the checksum only; `ratchet ci init --force` rewrites it. `check --ci` runs for pull requests only, so a manual run (`workflow_dispatch`) still lints and tests.
- **`ratchet ci fetch`** is the step before `check --ci` in that workflow, and the only other one with the token. Git sends the token with the first request (git 2.46 or newer; an older one waits until the server asks for a login). It fetches the tip of the target branch. When the checkout starts at that tip, which is what GitHub's merge commit does, that is all `check --ci` needs. When the target branch moved on after GitHub made the merge commit, it fetches the commits of both sides without their files, to see that the change still starts at the merge commit's first parent, and sets `origin/<target>` in the checkout to that commit. Otherwise it fetches every branch and tag with the whole history, as `fetch-depth: 0` does: the target branch was rewritten or deleted, or got its first rules since, the job checked out another commit, no variable names a target branch (a merge queue, a push), or a rule runs a command (`check: { command }`), which may read the history. The report is the same either way, and a fetch that fails fails the step (exit 3). In a repository with a long history checkout and second fetch of everything together take up to twice as long as a checkout with `fetch-depth: 0`. So when you add the first rule that runs a command, set `fetch-depth: 0` in the checkout step or write the workflow again with `ratchet ci init --force`. A workflow written by an older version has `fetch-depth: 0` and goes on working without this step; `ratchet ci init --force` rewrites it. If you change the generated one to check on other events too, take the `if:` away from both steps. A later step of your own that reads the history needs `fetch-depth: 0`.
- **`ratchet check --ci`** evaluates rules from the **base commit** against `merge-base(base, head)..head` and rejects undeclared weakening (lowered level without `ratchet demote --reason "..."`, removed block/example, narrowed scope, or weaker matcher). A `pattern:` changed into another one is not compared: read such a change yourself. The rules are read at the merge-base. A branch cut before the base had any rules is held to the rules at the tip of the base (the output says `from the tip of <base>`), and only the first rules of a repository, which no base has, are read at the head. Pass the base branch or its tip as `--base`: a `--base` that is the commit the branch was cut from has nothing newer to read. In a clone made with a filter (`filter: blob:none`, or `sparse-checkout` in `actions/checkout`), git fetches the files it lacks when they are read, together and not one by one. The remote then has to be reachable, and for a private repository `persist-credentials: false` has to go: a rule file that cannot be fetched fails the check, it does not count as missing.

---

## CLI Output & Color

- CLI commands automatically apply ANSI color styling when `stdout` is a TTY and emit plain text when output is piped or redirected.
- Use the global `--color <auto|always|never>` flag to control color explicitly.
- Environment variables: `NO_COLOR` (any non-empty value) and `TERM=dumb` disable color; `FORCE_COLOR` / `CLICOLOR_FORCE` force color even when `stdout` is not a TTY.

---

## Limits and what is not built

- Headings must be ATX (`## title`); 4-space indented fences are reported as `E001` (auto-fixable with `ratchet lint --fix`).
- AST rules (`check: { ast }`) are parsed and skipped (`check --ci` exits 3 if enforced), and `ratchet lint` reports each one as `W111`; `check: { command }` runs at Stop and in `ratchet check`.
- A `pattern:` of a `run`, `write` or `tool` rule may compile to at most 1 MiB, the most a hook loads; a larger one is `E001` in `ratchet lint`, with what to change. A pattern written in ASCII with no `\x`, `\u` or `\p` escape is matched with ASCII classes on ASCII text (`\w` is `[A-Za-z0-9_]`), which is what keeps `\w{24}` small; on text with other characters the Unicode classes apply.
- `.ratchet/checks.yaml` may nest flow collections (`[...]`, `{...}`) 128 deep.
- Symbolic links: a guidance file, `.ratchet/`, a harness's hooks file or the lint baseline that is reached through a link to somewhere outside the repository is not read and not written, and the command that would have written it says so. A link to a file of the same repository is followed as before.
- The launchers a `when: run` rule reads through are a fixed list (`env`, `sudo`, `timeout`, `xargs`, `nohup`, `strace`, `flock`, `taskset`, `chroot`, `systemd-run`, `setpriv`, `run0`, `prlimit`, `busybox`, `su -c`, `script -c`, `trap`, `parallel` and others of their kind, besides the shells and `eval`). The shells are the POSIX ones (`sh`, `bash`, `zsh`, `dash`, `ash`, `ksh`, `mksh`, `yash` and their kind) and `csh`, `tcsh`, `fish`, `nu`, `elvish` and `xonsh`. The script of one of the last six is read as a POSIX script: a command written plainly in it is found, some forms of those languages are not (`nu -c 'if $x { npm i }'`), and the call is opaque, so `on_opaque` decides about it. A program that runs another and is not on the list (`npx`, `docker exec`, `ssh`, an interpreter) is not looked into, unless the rule sets `on_opaque: ask` or `deny` and its command stands behind that program, as plain words or as a script in quotes (see above). Only the human-only guard, which keeps an agent from running `ratchet off` or `ratchet approve`, also reads the words of a package runner (`npx`, `pnpm`, `yarn`, `bun`, `npm`, `corepack`, `uv`, `uvx`, `pipx`, `poetry`, `bundle`, `mise`, `direnv`, `nix`): the words after each one that names `ratchet` (`ratchet@1.2.3`, `nixpkgs#ratchet`) are read as its arguments.
- Not built: an AST engine, a language server, importers from external linter configs, pre-push hooks.
