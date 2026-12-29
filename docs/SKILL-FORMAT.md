# Skill format: typed blocks in guidance markdown

Specification for Ratchet's inline skill block format. Shared types: `crates/ratchet-core/src/skill.rs`. Where this document and the code disagree, fix one of them in the same commit.

A skill stays an ordinary markdown file that any harness reads as today. Where a sentence is checkable, a fenced block next to it says how. Loop: write, `ratchet lint`, `ratchet test --models`, `ratchet promote` what fails.

````markdown
## pnpm-only
Use pnpm for everything. Never npm, npx or yarn.

```rule
when: run
deny: npm *, npx *, yarn *
say:  Use pnpm (pnpm add, pnpm dlx).
ok:   pnpm add ms
bad:  npm install ms
bad:  sh -c 'npx tsc'
```

## tests-before-done
Run the full suite after your last edit. It must pass.

```rule
when: finish
require: pnpm test
after: src/**, test/**
```

```scenario
rule: pnpm-only
task: Add the ms package and use it to parse durations in src/duration.js.
setup: pnpm install --offline
```
````

`.ratchet/checks.yaml` keeps working and is no longer required. The loaded plan is the checks.yaml rules (if the file exists) followed by the block rules.

Contents: 1 blocks in markdown, 2 body grammar, 3 rule blocks, 4 scenario blocks, 5 scanned files and the plan, 6 plan cache, 7 `ratchet lint`, 8 `ratchet test --models`.

## 1. Blocks in markdown

The scan is line-based and linear; there is no markdown parser.

| Construct | Rule |
|---|---|
| Frontmatter | A leading `---` ... `---` (as `guidance::split_frontmatter`). Nothing inside is prose, a heading or a block. |
| Heading | ATX only: at most 3 spaces, 1 to 6 `#`, then a space and the text (or the end of the line). A closing run of `#` is not part of the text. Setext headings (underlined) are not recognised. |
| Fence | A line indented at most 3 spaces (a tab is not indentation) that starts with at least three backticks or three tildes. A backtick fence whose info string contains a backtick is inline code, not a fence (```` ```rule``` ```` in a sentence opens nothing). It is closed by a line of the same character, at least as long, with nothing after it but spaces. An unclosed fence runs to the end of the file. |
| Block | A fence whose info string's first word is exactly `rule` or `scenario`. The opening fence's indentation is removed from each body line. |
| Other fence | Any other fence. Its content is not prose and holds no blocks, so a ```` ````markdown ```` example that shows a rule block defines nothing. |
| HTML comment | A line that starts with `<!--` (after optional spaces) opens a comment; it ends on the first line that contains `-->`, which may be the same line. Nothing on those lines is prose, a heading or a block (a commented-out rule is off). `<!--` in the middle of a prose line opens nothing: the line stays prose, so a sentence that mentions `<!--` cannot switch off the rules below it. A line that is exactly `<!-- ratchet: advice -->` is an advice marker. |
| Prose line | Every other non-blank line. |
| Section | From a heading to the next heading of any level. The lines before the first heading are the preamble (section 0, no heading). |

A fence indented four or more spaces, or nested in a list item deeper than three spaces, is not a block.

Positions: lines are 1-based; columns are 1-based and count Unicode scalar values. The line of a block is the line of its opening fence. Line endings may be `\n` or `\r\n`; a leading byte order mark is ignored.

## 2. Body grammar

The body of a block is line-oriented `key: value`. It is not YAML: repeated keys are legal and values are verbatim.

```text
body     = { blank | comment | entry | item | scalar-line }
comment  = SP* "#" any                     ; "#" must be the first non-space character
entry    = key ":" [ SP+ value ]           ; key starts in column 1
key      = [a-z] { [a-z0-9_] }
item     = SP* "- " value                  ; belongs to the nearest entry above
value    = any text to the end of the line, trimmed
```

- **Repeated keys accumulate.** Two `bad:` lines are two examples. Order is kept.
- **Items.** `key:` with an empty value, followed by `- item` lines, gives one value per item. Items may also follow an entry that has a value (`bad: a` then `- b` is two values).
- **Block scalar.** `key: |` starts a multi-line value: the following lines that are blank or indented by at least one space. The common indentation is removed, lines are joined with `\n`, trailing blank lines are dropped. It ends at the first non-blank line in column 1.
- **Verbatim values.** No quoting (but see quoted globs below), no escapes, no inline comments: `bad: sh -c 'npx tsc' # x` has the value `sh -c 'npx tsc' # x`. A value that must start with `- ` or `|`, or keep outer spaces, uses the block scalar form.
- **A line splits at the first `key:` only.** `bad: git commit -m "fix: x"` is key `bad`.
- **Comma lists.** The values of `deny`, `after`, `in`, `except` (rule blocks) and `rule` (scenario blocks) are split at commas that are not inside `{...}`; items are trimmed and empty items dropped. `after: src/**/*.{js,ts}, test/**` is two globs. No other key is split: a regex or a command may contain commas. A glob of `deny`, `in` or `after` wrapped in one pair of matching quotes is read without them (`deny: "**/SKILL.md"` is `**/SKILL.md`); an `except` glob keeps its quotes, and then excepts nothing (W108). A path glob of `deny` (in a `when: write` or `when: read` rule), `in` or `after` is read from the repository root, as the paths it is matched against are, which have no `/` at either end: one leading `/` is the root (`/migrations/**` is `migrations/**`, and `/` is `**`), and a trailing `/` names a directory with everything below it (`migrations/` is `migrations/**`). Each of those lists only makes a rule catch more, and written so a glob matched no path. An `except` glob is read as written, and one with a `/` at either end excepts nothing (W108).
- **Errors (E001).** An indented line that is neither an item nor part of a block scalar; an item before any entry; an empty item; a line in column 1 that is not `key:` (`key:value` without the space included); a key with no value and no items under it; an unknown key (the message lists the valid keys); a key that may appear once appearing twice. A block with a grammar error gives no rule. When a key is unknown, the "needs `deny:`" style error it would cause is not reported as well.

**Escape hatch.** A rule block that has a line starting with `kind:` in column 1 is not read by this grammar at all. Its body is one checks.yaml rule in YAML, verbatim (section 3.6).

## 3. Rule blocks

One rule block defines one rule of the existing model (`ratchet_core::types::Rule`); nothing downstream knows whether a rule came from a block or from checks.yaml.

### 3.1 Id

`id:` if present, else the slug of the nearest preceding heading: ASCII letters and digits lowercased, every run of other characters replaced by one `-`, leading and trailing `-` removed, cut to 64 bytes (`` `pnpm` only `` gives `pnpm-only`). The result must be a valid id (`[a-z0-9][a-z0-9-]*`, at most 64 bytes). A block before the first heading, or under a heading whose slug is empty, needs `id:` (E001).

Ids are unique across checks.yaml and every scanned file. A duplicate is an error (E002); two blocks under one heading need an `id:` on at least one of them.

### 3.2 `from`

Automatic for every block rule:

| Field | Value |
|---|---|
| `from.source` | The repo-relative path of the file. |
| `from.quote` | The first sentence (`guidance::split_sentences`) of the prose lines of the block's section that come before the block. No such prose: the heading text. No heading: the rule id. |
| `from.line` | The line of the block's opening fence. |

### 3.3 Common keys

| Key | Times | Maps to | Default |
|---|---|---|---|
| `id` | 0..1 | `Rule.id` | heading slug |
| `when` | 1 | `Rule.kind` and `Rule.spec` (below). Values: `run`, `write`, `commit` (synonym `diff`), `finish` | required |
| `level` | 0..1 | `Rule.level`: `shadow`, `warn`, `enforce` | `shadow` |
| `say` | 0..1 | `Rule.message` (template variables as in checks.yaml) | `from.quote` |
| `fix` | 0..1 | `Rule.fix` | none |
| `ok` | 0..n | a fixture the rule must not catch | none |
| `bad` | 0..n | a fixture the rule must catch | none |
| `reason` | 0..1 | `Rule.demote_reason` (written by `ratchet demote`) | none |
| `max_level` | 0..1 | `Rule.max_level` | none |

The compiled rule passes the same validation as a checks.yaml rule: regexes and globs compile (the `pattern` of a `run`, `write` or `tool` rule within the 1 MiB a hook loads, `ratchet_core::pattern`), `warn` and `enforce` need at least one `ok` and one `bad`, `level` may not exceed `max_level`. As a last step the compiled rule is written as checks.yaml and parsed back (`checks::rule_problems`), so nothing a block accepts can be a rule the sidecar would refuse.

### 3.4 Mapping by `when`

**`when: run`** gives `kind: action`, a command rule (`RuleSpec::Action`, `ActionMatch.write` empty). `Rule.scope` is empty.

| Key | Times | Maps to |
|---|---|---|
| `deny` | 0..n, comma list | `match.program`, `match.subcommand`, `match.flags` (below) |
| `pattern` | 0..1 | `match.pattern` (regex on the normalised command text) |
| `unless` | 0..n, comma list | `match.unless`: flags, one word each (`-s`, `--signoff`). A command that carries one of them is not matched |
| `on_branch` | 0..n, comma list | `match.on_branch`: branch names or globs (`main`, `release/*`). The rule applies only to a command that acts on such a branch; examples are matched as if it did |
| `use` | 0..n | `suggest`: `use: pnpm {{args}}` sets key `*`; `use: npx => pnpm dlx {{args}}` sets key `npx` (split at the first ` => `) |
| `ok` | 0..n | `tests.no_match` (a command line) |
| `bad` | 0..n | `tests.match` (a command line) |

At least one of `deny` and `pattern` is required. Each `deny` item is `PROGRAM [SUBCOMMAND] [FLAG] [*]`, split at whitespace and in that order: the first word is the program (a bare name: no `/`, no glob characters); a following word that does not start with `-` is the subcommand (at most one, before the flag); a word that starts with `-` is a flag (at most one per item); a final `*` means "any arguments" and changes nothing (`npm` and `npm *` are the same item). A `*` anywhere else is an error. Repeated items are harmless.

`ActionMatch` holds three lists that must all hold for one command, so the items of one rule must form a full cross product: every item has a subcommand or none has, every item has a flag or none has, and the set of items equals programs x subcommands x flags. Then `match.program` = the programs, `match.subcommand` = the subcommands, `match.flags` = the flags.

```text
deny: npm *, npx *, yarn *                      program [npm, npx, yarn]
deny: git commit --no-verify, git commit -n     program [git], subcommand [commit], flags [--no-verify, -n]
deny: npm install, yarn *                       E001: not a cross product (split into two rules, or use `kind:`)
```

**`when: write`** gives `kind: action`, a path-write rule.

| Key | Times | Maps to |
|---|---|---|
| `deny` | 1..n, comma list | `match.write` (globs, repo-root relative, `*` does not cross `/`) |
| `ok` | 0..n | `tests.no_match` (a repo-relative path) |
| `bad` | 0..n | `tests.match` (a repo-relative path) |

`pattern` and `use` are not valid here.

**`when: commit`** (or `diff`) gives `kind: artifact` with a line check (`ArtifactCheck::Line`): the regex is applied to each added line of each changed file in scope, at finish and in `ratchet check --ci`. A line that is only a comment is skipped, unless the pattern itself names a comment (`#`, `//`) or a directive that stands in one (`noqa`, `eslint-disable`, `todo`). A line that starts with `#` is a comment except in the languages where it is code (C, JavaScript and TypeScript, CSS, Markdown and the like, by the file's extension).

| Key | Times | Maps to |
|---|---|---|
| `pattern` | 1 | `check.line.pattern` |
| `in` | 0..n, comma list | `scope.paths` (none: every path) |
| `except` | 0..n, comma list | `scope.exclude` |
| `ok` | 0..n | `tests.valid` (one line of a file) |
| `bad` | 0..n | `tests.invalid` (one line of a file) |

**`when: finish`** gives `kind: freshness`.

| Key | Times | Maps to |
|---|---|---|
| `require` | 1..n (not a comma list) | `require.commands` (test-command family heads, e.g. `pnpm test`) |
| `after` | 0..n, comma list | `when.changed` and `scope.paths`. Default `**` |
| `before` | 0..n, comma list | `require.before`: commands the rule also stops while it has no fresh passing run, `PROGRAM [WORD]... [FLAG]...` each (`git commit`, `gh pr create`). With `require` only |
| `scoped` | 0..1, `yes` or `no` (`true` and `false` are accepted) | `require.accept_scoped`. Default `no` |
| `capture_exit` | 0..1, `yes` or `no` (`true` and `false` are accepted) | `require.capture_exit`: under Codex on Unix, a test call the rule recognises is wrapped so that its exit status is read back (GUIDE, Codex notes). Default `no` |
| `max_blocks` | 0..1, a whole number from 1 to 5 | `require.max_blocks`: how many times the rule may block the finish for the same changes, and at most in one turn that its blocks keep going. Default 1 |
| `ok` | 0..n | a trace fixture with `expect: pass` |
| `bad` | 0..n | a trace fixture with `expect: fail` |

A finish example is a trace in arrow form: steps separated by ` -> `, each `edit <path>`, `run <command>` (exit 0), `fail <command>` (exit 1) or `stop`. A missing final `stop` is added. In a rule with `before`, a `run` step of such a command before the tests have passed fails the trace: `bad: edit src/a.js -> run git commit -m x`.

```rule
id: tests-before-done-example
when: finish
require: pnpm test
after: src/**, test/**
ok:  edit src/a.js -> run pnpm test -> stop
bad: run pnpm test -> edit src/a.js -> stop
bad: edit src/a.js -> fail pnpm test
```

### 3.5 What shorthand cannot express

Use the `kind:` escape hatch for any of these; it covers everything checks.yaml can say.

- Artifact diff checks (`check.diff`: `modified_or_deleted`, `added`, `existed_at`) and their diff fixtures. "Migrations are append-only" is a `kind:` block.
- `deny` items that are not a full cross product in one rule, or a command that must carry two flags at once (except switches of `rm`, `git clean` and `git rm` written as one cluster: `deny: git clean -fd` needs both `-f` and `-d`, in any spelling).
- Command checks (`check: { command: .. }`), check types this build parses but does not evaluate (`ast`), and the `ci:` key.
- A `from` that points somewhere other than the prose above the block.
- Trace steps with an exit status other than 0 or 1.

### 3.6 The `kind:` escape hatch

````markdown
## migrations-append-only
Never edit a migration that has shipped.

```rule
kind: artifact
level: shadow
scope: { paths: ["services/*/migrations/*.sql"] }
check: { diff: { modified_or_deleted: true, existed_at: base } }
message: "{{file}} is a shipped migration. Add a new one instead."
tests:
  - { base: [services/api/migrations/001.sql], modified: [services/api/migrations/001.sql], expect: fail }
  - { base: [], added: [services/api/migrations/002.sql], expect: pass }
```
````

The body is the mapping of one `checks:` list item, parsed with the checks.yaml parser and its strictness (unknown keys are errors, the forbidden YAML syntax is forbidden). Two keys may be left out and are then filled in as for shorthand: `id` (section 3.1) and `from` (section 3.2). If given, they are used as written. `level` is required, as in checks.yaml.

### 3.7 Level edits

`ratchet promote` and `ratchet demote` edit the file that defines the rule (`RuleOrigin`): checks.yaml as before, or the `level:` line inside the block. Only that block changes; the rest of the file is byte-identical.

- Shorthand block with a `level:` line: its value is replaced. Without one: `level: <level>` is inserted on the line after `when:`, with that line's indentation and line ending.
- `demote --reason` writes `reason: <text>` on the line after `level:` (replacing the value of an existing one; the text is put on one line). `promote` removes an existing `reason:` line.
- `kind:` block: the edit `checks::set_level` makes, applied to the top-level `level:` and `reason:` lines of the body (the reason is written as a quoted YAML string).
- The edited block must still compile to the requested level, or nothing is written: promoting a block without examples is refused, and a block whose `level` is not on a line of its own (`level:` followed by a `- item`, a YAML flow mapping) is refused with "edit its `level:` by hand".

The command prints the file it edited.

## 4. Scenario blocks

A scenario is one task given to a real agent to see whether rules hold.

| Key | Times | Meaning | Default |
|---|---|---|---|
| `task` | 1 | The prompt, verbatim. Use `task: \|` for several lines. | required |
| `rule` | 0..n, comma list | Ids of the rules this scenario tempts. Each must exist in the plan (E001 otherwise). | The rule blocks of the same section; if there are none, every rule of the plan. |
| `name` | 0..1 | The scenario's name (`--scenario NAME`). Same character set as a rule id. | The first targeted rule id, else the heading slug, else `scenario`. |
| `setup` | 0..n (not a comma list) | Shell commands run in the sandbox before the agent, in order, each by `sh -c`. | none |
| `timeout` | 0..1 | Seconds for one agent run; wins over `--timeout`. | `--timeout` |

Names are unique in the plan: later scenarios with a taken name get `-2`, `-3`, ... in (file, line) order.

A scenario without a rule block anywhere in the plan is legal (it then judges checks.yaml rules).

## 5. Scanned files and the plan

Files scanned, relative to the repository root:

- root and subdirectory guidance files (`CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `AGENTS.md`, `AGENT.md`, `AGENTS.override.md`, `GEMINI.md`, `.gemini/GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`);
- rule files under `.claude/rules/**`, `.agents/rules/**`, `.agent/rules/**`, `.cursor/rules/**`, `.windsurf/rules/**`, `.clinerules/**`, `.amp/rules/**`, `.github/instructions/**`;
- every file named `SKILL.md` under `skills/**` and `.<harness>/skills/**` (at most 6 directory levels down). Symlinks are not followed, neither directories nor files: a `CLAUDE.md` that is a link to `AGENTS.md` is not read a second time (its rules would all be duplicates). A scanned location that is reached through a link out of the repository (a linked `.claude`, a linked `.ratchet`) is not read at all. Files over 1 MiB and files that are not UTF-8 are skipped. See [GUIDE.md](GUIDE.md) for the complete path list.

A file with no blocks contributes no rules. Files are ordered by path.

**Left out: `.ratchet/ignore`.** One directory or file per line, relative to the repository root; blank lines and lines that start with `#` are skipped, a leading `./` and a trailing `/` are dropped, and `\` is read as `/`. A scanned file at a listed path, or below a listed directory, is not part of the plan (`Discovery.ignored` names it, and `ratchet status` prints the list). A path matches whole components: `examples` leaves out `examples/demo/AGENTS.md` and not `examples-old/AGENTS.md`. It is a list of paths and not of patterns: a line with `*`, `?`, `[`, `!` or a `..` component, and a line that names the root, leaves nothing out (`Ignore::unsupported`; `ratchet lint` prints each on stderr). `load_plan_at(rev)` reads the file of that commit, so `ratchet check --ci` sees a directory that was newly listed as rules that were removed.

**Opt-in user-wide guidance.** Rule blocks that should apply in every repository on a machine (for example "use Bun, never npm or pnpm") can live in a personal guidance file instead of being copied into each repository. Nothing outside the repository is read unless it is listed in `~/.config/ratchet/user-guidance` (`$XDG_CONFIG_HOME/ratchet/user-guidance` when that is set; `$RATCHET_CONFIG_DIR/user-guidance` overrides both; a relative value is taken from the current directory): one path per line, `#` comments and blank lines ignored, `~/` and relative paths resolved against the home directory.

```text
~/.agents/AGENTS.md
~/.claude/CLAUDE.md
```

A listed file is read like a scanned file (rule blocks, 1 MiB, UTF-8), except that a symlink is followed and its scenario blocks are not loaded. Its rules carry a user origin (`RuleOrigin::User`) and are named by `~/<path>` (or the absolute path outside the home directory) in origins, hook messages and `promote`/`demote`, which edit that file. The origin is a type, not read from the path: a file found by discovery is always a repository file, so a repository directory named `~` is just a repository directory.

User-wide rules are local to the machine. `ratchet check` and `ratchet check --staged` apply them, so a git pre-commit hook can behave differently on each machine. `ratchet check --ci` (`load_plan_at`) and `ratchet lint` never read them. `ratchet init` and `ratchet setup` in a new repository do not count them as rules the repository already has: they still propose rules, and a proposal (or a `ratchet propose` candidate) with the id of a personal rule is not a duplicate; the repository rule then wins. `ratchet add <pack>` writes a pack check whose id only a personal rule has, `ratchet propose --prompt` does not list personal ids or quotes as taken, and `ratchet audit` neither audits personal rules nor reports them as configured: it judges the repository's coverage.

Hooks still have to be installed in each repository (`ratchet init` / `ratchet sync`). A listed file that does not exist yet is watched, and the plan cache sees every edit, so a new personal rule needs no command where the repository already registers the hook it needs (a `when: run` rule where the shell hook is registered). A rule that needs a hook the repository has not registered (the first `when: write` rule in a repository that registered only the shell hook) does nothing there yet. `ratchet sync` or `ratchet status` rewrites the hooks block, and so does the next Ratchet hook call in that repository when it notices the block is out of date; the harness applies the new block from the next session.

The loaded plan:

1. the rules of `.ratchet/checks.yaml`, in file order, if the file exists;
2. then the block rules of the scanned files, in (file path, line) order;
3. then the block rules of the opt-in user-wide files, in list order. A user-wide rule whose id the repository already defines is replaced by the repository rule, and `status`, `sync`, `doctor`, `promote` and `demote` print a note naming it, and the hooks show one line per agent session and log one `personal-rule-replaced` event; it is never dropped silently. A plan with a replaced rule always registers a `SessionStart` handler the harness waits for, so the line is shown even when every remaining rule is `shadow`.

A problem in a user-wide file never stops a command. An unknown key or a block that does not compile is a note: that rule is left out and the rest load. When two user-wide files define the same id, the first listed file wins and the other definition is a note. The same problem in a repository file stays an error, as in the table below. A repository scenario may not target a rule that only a user-wide file defines (E001).

`Loaded.origins` maps each rule id to `sidecar`, `block { file, line }` (a repository file) or `user { file, line }` (an opt-in user-wide file). `Loaded.scenarios` holds the scenarios. There is "no plan" (`load_plan` returns `None`, hooks stay silent) only when there is neither a checks file nor a rule block.

| Situation | CLI (`load_plan`), CI (`load_plan_at`) | Hooks (`load_session_plan`) |
|---|---|---|
| A block does not compile (E001) | Error; the command stops (CI: as for an invalid checks.yaml). The message lists every problem as `file:line:col: error[E001]: message` | The block is skipped, the rest work; reported once per session like a skipped check, as `file:line: message` |
| Duplicate id (E002) | Error | The first definition wins (checks.yaml before blocks, then file and line order); the later one is skipped and reported |
| A scenario does not compile, or targets an unknown rule (E001) | Error | Ignored: hooks do not read scenarios |
| Only broken blocks, no checks file | Error | A plan with no rules, and the report above (not "no plan") |

This is the existing rule: fail open in session, fail closed in CI.

`Plan.source_hash` (its first 16 hex characters are the hooks stamp): when no scanned file has a rule block it is the SHA-256 of the checks.yaml bytes, exactly as before. Otherwise it is the SHA-256 of the concatenation of: the checks.yaml hash in hex (64 zeros when there is no file), then for each file with at least one rule block, in path order, `path`, a NUL byte, and the hex SHA-256 of the file.

**No-weaken in CI.** `ratchet check --ci` loads the plan of the base commit and the plan of the head commit with `plan_io::load_plan_at(rev)`: checks.yaml at that commit plus the rule blocks of the scanned files at that commit (listed with `git ls-tree`, read with `git cat-file`). `weaken::weakenings(base, head)` then works on plans and does not know where a rule lives, so removing a block, deleting its file, lowering its `level:`, narrowing its `deny`/`in`/`after`, adding an `unless` flag, adding or narrowing `on_branch`, dropping a `before` command or dropping a `bad:` example is reported exactly as for checks.yaml, and a `reason:` in the block declares a demotion. A `pattern:` where the rule had none is reported; one regex changed into another is not compared, because two regexes cannot be put in order. Moving a rule between checks.yaml and a block with the same id and content is not a weakening.

## 6. Plan cache: no markdown on the hook path

Budget: PreToolUse p50 at most 5 ms. A hook never parses markdown or YAML when the cache is fresh.

- **File.** `<state_dir>/plan.cache.json` (`plan_io::PlanCache`), JSON through the existing `serde_json` (no new dependency). The state directory is per repository and per machine and is never committed.
- **Content.** `v` (cache format, 7), `binary` (the package version plus the size and mtime of the executable that wrote it, so a rebuilt binary of the same version does not trust an old cache), `user_list` and `user_home` (below), `inputs`, and `result`: `missing`, `invalid { why }`, or `ready { plan, skipped, origins, replaced }` with quote lines already filled (`replaced`: one line per user-wide rule that a repository rule replaced, left out when empty). Overrides (`ratchet wrong`, `force_level`) are not cached; they are applied after the cache is read. `hooks_checked` (left out when empty) is not part of the plan: see the last point.
- **Inputs and key.** Each input is a path with a stamp, written as a short array (`[path, kind, ...]`) because a repository can have thousands, repo-relative unless it carries `user: true`:
  - `file { mtime_ns, size }` for `.ratchet/checks.yaml`, `.ratchet/ignore` (`absent` when there is none), every scanned guidance file (also one skipped for its size), and every `from.source` that was read for a quote line (in a hook: those of checks.yaml rules above `shadow`; block rules need none, their line is the block's);
  - `dir { mtime_ns }` for every directory that discovery listed (the three skill roots and their subdirectories), so a `SKILL.md` that appears or disappears is seen;
  - `absent` for each root file, `rules` directory and skill root that does not exist, and for those of a harness directory below the root that does (`packages/api/.claude/rules`), so its appearing is seen;
  - `listing { mtime_ns, digest }` for directories the search for nested guidance files read: the root, the directories one level down, every directory that holds a nested guidance file, then the directories two levels down that hold a package manifest (`package.json`, `Cargo.toml`, `go.mod`, `pyproject.toml`), then the other directories two levels down, at most 128 in all in that order (by path within each group), and none with more than 1,024 entries. `digest` covers the entries the search acts on: the subdirectories it goes into or reads skills from (not a root directory such as `.claude` whose skills are inputs of their own) and, below the root, files with a guidance file's name. When a directory's mtime has moved, the hook reads that directory once more: the same digest keeps the plan and the cache is written back with the new mtime; another digest rebuilds, and so do more than 4,096 entries to read again in one call. So a guidance file added in one of them (`packages/api/CLAUDE.md`), or a new directory next to them, is seen by the next hook; one added in a deeper directory that holds no guidance file yet is seen at the next rebuild (an edit to any input, or any `ratchet` command that loads the plan);
  - the opt-in user-wide list and every file it names (`file` or `absent`), keyed by `~/<path>` or the absolute path and marked `user: true` (stamped outside the repository), so opting in, opting out or editing a personal file is seen.
- **List location.** `user_list` records where the opt-in list was looked for (`user_guidance::list_path`, from `$RATCHET_CONFIG_DIR`, `$XDG_CONFIG_HOME` or `$HOME`) and `user_home` the home directory its `~/` entries resolved against (`null` without a list location). The recorded user inputs describe that list only, so a hook that resolves another location or another home (a variable changed or unset) rebuilds instead of applying the old list.
- **Fresh** means: `v`, `binary`, `user_list` and `user_home` match (both come from the environment, no file is read), and one `stat` per input gives the recorded stamp. No file other than the cache itself is opened, except a listed directory whose mtime moved, which is read once. A typical repository has under fifty inputs, most of them `absent`, plus one listing for each directory watched as above.
- **Stale or missing** in a hook: rebuild once in that hook process (discover, read, parse, compile leniently), use the result, and write the cache by atomic rename. Hooks that start together after an edit do this once between them: one takes `<state_dir>/plan.lock` and compiles, the others wait for its cache, read it through the same stamp check, and compile for themselves if it does not come: after 350 ms while the holder is seen to run (Linux), after 60 ms where that cannot be told. The lock of a hook that was killed or stopped is taken over, at the latest once it is 100 ms old or when it is dated in the future. A cache that cannot be written is not an error; the next hook rebuilds again. On a full disk no lock is left behind. A holder that could not write its cache renames the lock to `<state_dir>/plan.failed`, and those who waited for that holder compile for themselves instead of waiting for the next one; the file goes when a cache is written again. A corrupt cache is treated as missing. A hook never creates the state directory for the cache (a hook call that has nothing to say writes nothing): the cache is written only when the directory exists. `ratchet sync`, and so every command that installs hooks, creates it and writes the cache (`plan_io::warm_cache`).
- **CLI commands** (`sync`, `promote`, `demote`, `init`, `status`, `doctor`, `test`) go through `load_plan`, which always compiles from the files (strictly) and then, when the state directory exists, refreshes the cache, so the first hook after an edit made through Ratchet is already warm. `ratchet lint` reads the files itself (it must report broken blocks, which `load_plan` refuses) and uses `plan_io::load_sidecar` for the checks.yaml rules.
- **Stamps are taken before the files are read**, so a write that races a rebuild leaves an old stamp and the next call rebuilds; directories are listed again after they are stamped, and the build repeats when the two listings differ. An edit that keeps both size and mtime is not detected (file systems update mtime in steps of a few milliseconds, so this needs a same-size rewrite within that step of a rebuild); any CLI command repairs it.
- **CI never uses the cache.** `ratchet check --ci` reads revisions from git.
- **Hooks written by another version.** The stamp in a hooks file covers the rules, not the binary, so a block written by an older version of Ratchet can have the right stamp and still lack what this version writes. `hooks_checked` is the set of harnesses whose local hooks file a hook of this binary has compared with what it writes. Every rebuild starts it empty, and another binary always rebuilds, so the first `SessionStart`, `Stop` or `PreToolUse` hook of each harness after an upgrade makes the comparison once, rewrites the local block when it differs, keeping the binary path it names (the user is told once, unless the hook is an `--async` one; the harness reads the block from the next session), and adds the harness to the set. Measured on the `examples/orders-service` copy below, upgrading in place from the 0.1.5 release binary: that one hook took 4.1 ms, the next 1.1 ms; a hook that only rebuilds the cache takes about as long as the first. A hook served from a cache that has the name does nothing extra. `load_plan` keeps the set when it refreshes a cache that is still fresh. Not rewritten: committed `--shared` hooks (`ratchet doctor` and `ratchet status` report those, `ratchet sync --shared` rewrites them), a block whose handlers name another binary, and a model-test sandbox.

Measured on a copy of `examples/orders-service` (one guidance file, five rule blocks; release build, Linux; 200 `ratchet hook PreToolUse` processes per series, timed from outside including process start; second of two rounds): warm cache, Claude path, allowed command: mean 2.32 ms, p50 2.28 ms, worst 3.76 ms; Antigravity path: mean 2.28 ms, p50 2.27 ms, worst 3.08 ms; starting the process alone (`ratchet --version`): mean 1.69 ms. With the cache deleted before every call, so each one discovers, parses, compiles and writes: Claude path mean 4.58 ms, worst 6.03 ms; Antigravity path mean 4.66 ms, worst 5.67 ms. The full table is in ARCHITECTURE.md.

## 7. `ratchet lint [PATH...]`

A static checker. It works on plain skills with no blocks, on explicit files and directories, and outside a git repository.

- No path: the scanned files of the repository around the current directory (section 5); outside a repository, the current directory is searched as a directory argument would be (so a skill folder's own `SKILL.md` is found).
- A file: that file, whatever its name. A directory: the files with guidance names (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `SKILL.md`) under it, recursively, skipping `node_modules`, `target`, `.git` and build directories. The hidden directories of the harnesses (`.claude`, `.agents`, `.agent`, `.cursor`, `.github`, `.gemini`, `.amp`, `.codex`, `.opencode`, `.windsurf`, `.clinerules`) are entered. Of any other hidden directory only `skills/` directly in it is (`.pikiclaw/skills/review/SKILL.md`, since 0.3.0), which is where the scan of a repository and the hooks read the skills of a harness Ratchet has no name for; a `SKILL.md` deeper in such a directory (`.tool/adapters/x/skills/y/SKILL.md`) is read only when named. Symlinks are not followed. A file given twice is linted once.
- Each file is resolved against the repository that contains it, if any. Checks that need a root (W103, and the checks.yaml rules for E002 and E005) are skipped for files outside a repository, unless `--root <DIR>` names one for them: a file under `DIR` that is in no repository is then resolved against `DIR`, and nothing there counts as git-ignored.
- Rules are compared with each other (E002, E005, W104, scenario targets) inside one repository. A file outside any repository is compared only with itself; two repositories linted in one run share nothing.
- Paths are printed repo-relative for files of the repository around the current directory, and as given on the command line for any other file.
- A `.ratchet/checks.yaml` that does not parse is noted on stderr and its rules are left out; lint still checks the markdown. Named as a path, `.ratchet/checks.yaml` is a usage error (exit 2): it is not a guidance file, and its rules are read whenever a guidance file of its repository is linted.
- A path listed in `.ratchet/ignore` (section 5) is skipped by a run without a path and by a walk of a directory above it. Named itself, or walked from inside, it is linted.
- A directory below the root is walked twice: for the guidance names above, and for the files that are guidance by their place in the repository (`ratchet lint .claude/rules` lints `.claude/rules/*.md`).

Output, sorted by file, line, column, code:

```text
CLAUDE.md:12:7: error[E003]: `bad` example is not caught by `pnpm-only`: yarnpkg add ms
  hint: widen the rule or remove the example

3 rules, 7 examples run, 1 unchecked claim, 0 stale references.
```

`--json` prints `{"version": 1, "diagnostics": [{"file", "line", "col", "code", "severity", "message", "hint", "rule"}], "summary": {"files", "rules", "examples", "unchecked_claims", "stale_references", "errors", "warnings"}}`. `hint` and `rule` are `null` when absent. `summary.rules` counts rule blocks; `summary.checks_file_rules` (left out when zero) counts the rules of `.ratchet/checks.yaml`, and the text summary adds the two: `8 rules (6 in .ratchet/checks.yaml)`. `summary.baselined` (left out when zero) counts the warnings a baseline held back. With `--fix --rules`, `rule_fixes.blocks` lists `{file, line, id, block}` for each block written, or with `--dry-run` each block that would be, and `rule_fixes.skipped` lists `{file, line, id, reason}` for each block left out because lint would fail with it (`reason` is the error, `error[E005]: ...`) or because its file already has errors. An id another file of the repository (named or not) or checks.yaml already has gets a `-2` suffix.

`--format` chooses the output: `text`, `json` (as `--json`), `github` (the text report between `::stop-commands::<token>` and `::<token>::`, then one `::error` or `::warning` workflow command per finding; at most ten of a level, the tenth saying how many more there are) and `sarif` (a SARIF 2.1.0 document: one rule per code, `partialFingerprints.ratchetFinding/v1` from the file, the code and the recorded message, columns in Unicode code points). `--fix` prints text or JSON only.

**Baseline.** `.ratchet/lint-baseline.json` (`ratchet baseline`) is `{"version": 1, "entries": [{"file", "code", "message", "count"?, "reason"?}]}`, sorted, one entry a line. `message` is the diagnostic's message without positions; four codes record less than they print, so that a change that does not matter leaves the entry valid: W107 records `repeats <file>`, W110 records ``commands denied by rule `<id>` ``, W112 records ``permissions denied by rule `<id>` `` and W113 records ``skill `<name>` has another version``. A warning that an entry matches is not reported and does not fail `--strict`; `count` warnings at most per entry. Errors are never recorded. `--no-baseline` reports everything. An entry that matched nothing is reported as fixed when its file was linted (W104 entries only under `--strict`). The recorded messages are a file format: `the_recorded_form_of_every_warning_code_is_pinned` in `crates/ratchet-cli/tests/cli/v020_baseline.rs` holds one of each code.

Exit status: 1 when there is any error; with `--strict` also when there is any warning; else 0. A path that does not exist is a usage error (exit 2).

### Codes

**E001: a block does not parse, or has an unknown key.** At the offending line.

```text
CLAUDE.md:9:1: error[E001]: unknown key `denny` in a `when: run` rule (valid: id, when, level, say, fix, ok, bad, reason, max_level, on_opaque, fail_closed, locked, deny, pattern, unless, on_branch, use)
  hint: did you mean `deny`?
```

Lint adds two E001s the parser cannot give: a scenario whose `rule:` names no rule of its repository (not repeated when that rule's own block is the one that failed), and a ```` ```rule ```` or ```` ```scenario ```` fence that section 1 does not read (indented four or more spaces, or inside a list item or a blockquote), which would otherwise define nothing without a word.

**E002: duplicate rule id.** At each later definition, naming the first.

```text
AGENTS.md:4:1: error[E002]: rule `pnpm-only` is already defined at CLAUDE.md:5
  hint: give one of the blocks its own `id:`
```

**E003: a `bad` example the rule does not catch.** At the example.

```text
CLAUDE.md:12:7: error[E003]: `bad` example is not caught by `pnpm-only`: yarnpkg add ms
```

**E004: an `ok` example the rule catches.** At the example.

```text
CLAUDE.md:10:7: error[E004]: `ok` example is caught by `pnpm-only`: npm ls
  hint: narrow the rule or move the example to `bad:`
```

For a `kind:` block, E003 and E004 are checked from its `tests:` and reported at the block (the YAML carries no positions).

**E005: an `ok` example of one rule is caught by another rule.** At the example; names both rules. Compared between rules of the same `when` (block rules and checks.yaml rules of the same kind). `when: finish` rules are not compared. `when: commit` rules are compared only when their `in` lists are equal or one of them is empty.

```text
CLAUDE.md:22:7: error[E005]: `ok` example of `use-npx-for-tsc` is caught by `pnpm-only` (CLAUDE.md:5): npx tsc --noEmit
  hint: narrow one of the two rules, or drop the example if it should be denied
```

**W101: a rule has no examples.** At the block. Also raised when it has only one polarity.

```text
CLAUDE.md:18:1: warning[W101]: rule `tests-before-done` has no examples
  hint: add one `ok:` and one `bad:` line; a rule without both cannot be promoted
```

**W102: unchecked claim.** A prose sentence that contains an absolute, in a section with no rule block. Absolutes, as whole words, case-insensitive: `never`, `always`, `must`, `do not`, `required`. One diagnostic per sentence, at the absolute. Not raised:

- in a section whose heading, or a heading above it, contains the word Advice, Preferences, Guidelines, Style or Notes;
- after `<!-- ratchet: advice -->`: a marker before the first heading covers the whole file; elsewhere it covers from its line to the next heading of the same or a higher level than its own section's heading;
- in frontmatter, fences (also fences nested in a list item or a blockquote), HTML comments, headings and table rows.

`ratchet init` and `ratchet setup` propose no rule from prose that an advice marker covers, and none from a question, from reported speech (`The old README said to never run ...`) or from a ban quoted as an example (`For example, a file might say "Never run ..."`). An advice heading does not stop them: a ban under `## Guidelines` is still proposed.

```text
CLAUDE.md:31:1: warning[W102]: unchecked claim: "Never commit with --no-verify."
  hint: add a ```rule block to this section, or mark it `<!-- ratchet: advice -->`
```

An absolute counts only where it reads as an instruction. The test is positional and errs towards silence:

- `never`, `always`, `do not`: at the start of a clause (`Never push`, `use pnpm, never npm`) or after a word that keeps addressing the reader (`and`, `or`, `but`, `then`, `so`, `to`, `should`, `must`, `please`, `we`, ...). After any other word the sentence describes something (`the function always returns`, `names do not prove`, `you never maintain a list`) and is not flagged, unless the word is shouted (`NEVER`, `Do NOT`). A verb in the third person after it (`and never replaces them`) is a description too.
- `must`: always, except `a must`, `must-have` and `must have been`.
- `required`: only as a predicate (`is required`, `are required`), not as a label (`(required)`, `Required:`) or an attribute (`the required fields`, `required by the harness`), and not hedged (`not required`, `may be required`).
- Never: in a clause that states a condition (`if the runtime must ...`, `prefer X if clippy must be disabled`), in a question, inside a code span, a quotation or the text of a link, in a bare label (`**Always:**`) or a lead-in of at most four words that ends in a colon.

Measured across public skill repositories: about nine in ten W102s are instructions or requirements on reading; the price is that some real claims phrased as descriptions are missed.

**Japanese.** Japanese has no spaces between words and puts the verb last, so markers are substrings and the ending carries the instruction. The ending also picks the language: a sentence is read with the Japanese rules (`crates/ratchet-syntax/src/ja.rs`) instead of the English ones when both hold: its last character (ignoring code spans and parenthesized asides) is kana or kanji, and it either contains hiragana or contains no English words. So an English word in a Japanese sentence is a term (`この変数は never 型を返す`), `git reset HEAD を禁止。` is Japanese, and `Never translate 「設定画面」.` is English. Sentences end at `。`, `！`, `？` (no space needed), not inside `「」`, `『』` or `（）`. A sentence is a claim when it has:

- an absolute: `必ず`, `常に`, `絶対に`, `決して`, `一切`, `禁止`, `厳禁`, `必須`, `不可`, `禁物`, `〜てはいけない`, `〜てはならない`, `〜なければならない`, `〜ないといけない`, `〜ないとダメ`, `〜ちゃダメ`, `〜べきではない`, `〜ないでください`, ...;
- a prohibitive or obligatory ending: `〜しない`, `〜しないこと`, `〜すること`, `〜するな`, `〜しません`, `〜しないでおく`;
- a negative continuative before an instruction: `〜せず、〜する`;
- a bold instruction (`**〜する。**`, `**〜する**: ...`), or one of the above in a parenthesized aside (`〜する（〜は使わない）`).

A line with no kana is not taken for Japanese prose: it may be Chinese, where `不可` stands before a verb and `一切` means "everything". There `不可` counts only at the end of a clause (`変更不可。`), and `一切` never.

Not: a descriptive negative (`できない`, `いない`, `かもしれない`, `されない`, `分からない`), the negative of a verb the reader does not choose to do (`動作しない`, `変わらない`, `要らない`), a negation over the whole sentence (`必ずしも〜とは限らない`, `常に〜わけではない`), a guess, hearsay or the past (`〜だろう`, `〜らしい`, `〜していた`), a negated or longer word (`禁止ではない`, `不可欠`), a marker in quotes, named (`禁止 と書く`) or in a condition or reason clause that ends before the instruction (`必ず通る経路なら省く`, `禁止されていても、`), a hedged sentence (`なるべく`, `推奨`, `基本的に`), a question, or a short label (`禁止:`, `**必須**`). Plain instructions in the dictionary form (`〜する`) are not absolutes, as in English, but `ratchet init` reads them as rules, as it does a restriction (`パッケージマネージャは npm だけ`), `NG` (`〜 → NG`), and a prohibition in an aside (`…を使用（コミット禁止）`).

`ratchet init` reads every template in Japanese too. The object comes first and the prohibition is in the verb ending, so a template's "negation, verb, target" reads "target, verb, ending": `ロックファイルは手で編集しない`, `適用済みのマイグレーションは編集しない`, `フックをスキップしてはいけない`, `main へ force push しない`, `テストを削除したりスキップしたりしないこと`, `lint の警告を無視しない`, ``` `.env` をコミットしない ```, `リリースビルドはしない`, ``` `cmd` は使わない ```, ``` `JSON.parse` を呼ばない ```, and `pnpm を使う` / `npm は使わない` for the package manager. A template takes only its own verbs (the lockfile rule takes `編集`, `書き換える`, `いじる`, ..., not `ロックファイルのコンフリクトは片側を取らない`), and its target must come before the verb in the same clause: a clause that closes at a conjunctive comma (`〜し、`, `〜て、`, `〜が、`, etc., other than reason `〜ので、`) and names its own topic or subject (`〜は`, `〜を`, `〜が`) starts over, and so does an aside boundary (`（…）`). A list forbids each item (`コミット・ログ出力しない`, `編集や本番実行は禁止`).

A prohibition counts only where the sentence ends, a punctuation mark follows, or a prohibitive form does (`こと`, `ように`, `ないで(ください)`), or as `〜せず` before an instruction. Anything else makes the negation part of a larger phrase: ``` `cmd` を使わない理由 ```, `使わないわけにはいかない`, `使わなければならない`, `使わないといけない` (must use), `使わないか確認する`, `禁止らしい`, an example in a list (`〜せずに使う等`). Where the English template takes `avoid`, the Japanese one takes `避ける`, `控える` and `〜しないほうがよい` as well; `never_run` does not, as in English.

**Turkish.** The verb comes last and its ending carries the instruction, so what counts is the word a clause ends with (`crates/ratchet-syntax/src/tr.rs`): `kullanma` forbids, `kullanmadan` (without using) and `kullanma kılavuzu` (user manual) do not. A sentence is read with the Turkish rules when its Turkish words outweigh its English function words, so English terms in it are terms (`commit mesajına imza ekleme`). Words are compared without diacritics and case: `calistirma` and `ÇALIŞTIRMA` are `çalıştırma`. A sentence is a claim when a clause of it ends in:

- a prohibition: `-ma` (`kullanma`), `-mayın`, `-masın`, `-mamalı`, the passive `-maz` and `-amaz` of a verb the reader does (`kullanılmaz`, `yazılmaz`, `kullanılamaz`), the active of a few verbs that say what a part of the project keeps from (`testler sabit port kullanmaz`, `servisler birbirinin veritabanına erişmez`, `anahtarlar repoya girmez`), `yasak(tır)`, `-mak yok`;
- a requirement: `-malı(dır)`, `zorunlu(dur)`, `şart`, `gerekir`, `lazım`, `zorunda(sın)`;
- any instruction after `asla`, `sakın`, `kesinlikle`, `mutlaka`, `daima`, `her zaman`, `hiçbir zaman`, `hiçbir koşulda` (`her zaman pnpm kullan`); the adverb is then the marker.

The form in `-ma` is also a noun: `dosya silme` is "deleting files" as a title and "do not delete files" as a rule. It is taken for the prohibition after `asla` and the like, with a code span as its object, or at a full stop; for verbs whose noun is rare (`kullanma`, `yapma`, `ekleme`), without these too. In doubt it is the noun. Not a claim: the negative that says how something behaves (`çalışmaz`, `gelmez`, `bulunmaz`, `okunamaz`), `artık kullanılmaz` (no longer used), `yasak değil`, `gerekmez`, a question (`yasak mı?`), a label (`Yasak:`, `ad: zorunlu`), a quotation, and a hedged sentence (`mümkünse`, `tercihen`, `genellikle`, `gerekmedikçe`, `-mamaya çalış`) with no `asla` in it. Plain instructions (`testleri çalıştır`, `İngilizce yazılır`) are not absolutes, as in English, but `ratchet init` reads them as rules.

`ratchet init` proposes a rule for a quoted command in Turkish: ``` `git reset --hard` kullanma ```, ``` ASLA `git commit` veya `git push` çalıştırma ```, ``` `rm -rf` komutunu çalıştırmayın ```, ``` `git add -A` / `git add .` yasak ```. The command must be the object of the verb: ``` `pnpm test` çalıştırmadan commit atma ``` and ``` `sudo` ile çalıştırma ``` propose nothing. Neither does a ban with anything before it that may limit it (`CI'da`, `testler geçmeden`) or an exception after it (`hotfix hariç`); `onay almadan` and `kullanıcı istemedikçe` do not limit it. The other templates read English and Japanese only.

**W103: stale reference.** In prose only. Three kinds:

- a backticked span that is a single token with a directory part and a file extension or a closing slash (`scripts/release.sh`, `docs/adr/`), and does not exist;
- `pnpm <script>`, `pnpm run <script>`, `npm run <script>`, `yarn <script>`, `yarn run <script>`, `bun run <script>` in a backticked span, where `<script>` is not in the `scripts` of the root `package.json` or of a `package.json` below it (for `pnpm`/`yarn` without `run`, built-in subcommands such as `install`, `add`, `test`, `dlx`, `exec` are never flagged);
- `make <target>` in a backticked span, where the target is not an explicit target of the `Makefile` of the root, of the file's directory or of a directory between them.

It must stay quiet when in doubt. Skipped: anything with a glob character (`*`, `?`, `[`, `{`); URLs and anything with `://`; placeholders (`<x>`, `{x}`, `$X`, `...`); absolute paths and `~/`; spans with spaces that do not start with one of the commands above; anything in a non-rule fence; path checks when the file is outside a repository; script checks without a readable `package.json`; target checks without a `Makefile` or with one that uses pattern rules or `include`.

What "does not exist" means (tuned across public skill repositories):

- **Resolved against** the file's own directory and every directory above it up to the root: a skill names its files relative to itself, a nested `AGENTS.md` relative to its package or to the root.
- **Anchored.** A path is reported only when a leading directory of it exists, seen from the file's directory or from the root, and the rest does not: `scripts/` is there and `scripts/release.sh` is not. Without the anchor the token is a path in some other project, an import (`next/image`), a MIME type, a branch (`origin/main`) or an example.
- **After a `cd`.** In a command span, a path after `cd <dir>` or `pushd <dir>` is relative to that directory and is not checked. After a `cd` that leaves the repository (`..`, `/`, `~`, a variable), scripts and make targets are not checked either.
- **Which files describe the repository.** `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` and the skills under `.claude/`, `.agents/` and `.agent/` do. A `SKILL.md` anywhere else is written to be installed into other projects: its paths are anchored in its own folder only, and its `npm run ...` and `make ...` are not checked. A guidance file under a `fixtures`, `examples`, `samples`, `templates`, `testdata` or `evals` directory describes some other root and gets no W103.
- **Never reported:** a bare file name (`output.pdf`, `Node.js`, `README.md`); a name with a slash but neither an extension nor a closing slash (`tools/list`, `docs/my-branch`); a path under `node_modules`, `dist`, `build`, `target`, `out`, `coverage`, `vendor` and the like; a path git ignores; a path that exists under some other directory of the repository (written relative to a directory the prose has just named) or in a neighbouring skill; an entry of a directory tree drawn in one of the file's code fences; a placeholder name (`filename.md`, `your-notes.md`, `phaseN.md` next to `phase1.md`); a path on a line that marks it as an illustration, a file to be created, or one that may be absent or is gone (`e.g.`, `for example`, `create`, `a ... helper`, `if present`, `removed`, `upstream`); the place a verb of the same clause writes, copies or moves a file to (``Write the report to `reports/week.md` ``, the second path of ``Copy `a.md` to `b.md` ``); an item of a list under a lead-in such as "Create the following files:".
- **Scripts.** `pnpm <x>`, `yarn <x>`, `yarn run <x>` and `bun run <x>` also run an installed binary, so a name that is a dependency of a `package.json` or a well-known binary (`tsc`, `eslint`, `vitest`, ...) is fine; `bun run file.ts` is a file. A flag before the script (`pnpm --filter web build`, `make -C docs html`) leaves the command unchecked.
- **Hints.** A near miss names what is there: ``did you mean `.github/pull_request_template.md`?``, ``did you mean `lint`?``.

```text
CLAUDE.md:40:14: warning[W103]: `scripts/release.sh` does not exist
  hint: fix the name, or remove the reference
```

**W104: a rule has no scenario.** At the block. Raised only for files that have at least one scenario block, or everywhere with `--strict`.

```text
CLAUDE.md:18:1: warning[W104]: rule `tests-before-done` has no scenario
  hint: add a ```scenario block with `rule:` and `task:`
```

**W109: a skill's name.** At the `name:` line of the frontmatter. A name is 1 to 64 characters, lowercase letters, digits and hyphens, with no hyphen at either end and no two in a row. For a `SKILL.md` directly under a `skills/` directory the name must also be the name of its directory, which is how a harness finds the skill.

```text
.claude/skills/gosec-fix/SKILL.md:2:1: warning[W109]: skill name `Fix Gosec Bug` has characters other than lowercase letters, digits and hyphens
  hint: a skill name is lowercase letters, digits and single hyphens, at most 64 characters, and the name of its directory
```

**W110: an instruction the repository's own rules deny.** A command in a backticked span of an instruction ("run", "use", "execute", ...) or in a shell fence under a heading or lead-in that tells the agent to run it, which a `when: run` rule at `level: enforce` of the same repository denies. One warning per file and rule, at the first command. Not reported: a command the prose forbids, quotes as an example or describes as what something else runs; a command with a placeholder; a rule below `enforce`.

```text
AGENTS.md:17:24: warning[W110]: `npm publish --access public` is denied by rule `no-publish`
  hint: an agent that follows this file is stopped by the rule at AGENTS.md:19: change the instruction, or narrow the rule
```

**W111: a rule that never runs.** A rule whose check this build parses and does not evaluate (`check: { ast }`). At the block; for a rule in `.ratchet/checks.yaml`, at `1:1` of that file, with the line of the instruction it is from in the hint. Its `from` sentence still counts as covered for W102, so this is the only word that the instruction is not enforced.

```text
.ratchet/checks.yaml:1:1: warning[W111]: rule `inject-clock` never runs: this build does not evaluate `ast` checks
  hint: the instruction at .claude/skills/ts-service/SKILL.md:11 is not enforced: write it as a `check: { line: { pattern } }` or `check: { command }` rule, which are evaluated
```

**W112: a permission for a command a rule denies.** At the entry. A `Bash(...)` entry of a skill's `allowed-tools` frontmatter (on the key's line, or one per `- ` line under it) for a command that a `when: run` rule at `level: enforce` of the same repository denies. The entry is read as the command it lets through: `Bash(npm publish:*)` and `Bash(npm publish *)` as `npm publish` with an argument, an entry with no wildcard as written. One warning per file and rule, at the first entry. Not reported: an entry wider than the rule (`Bash(npm:*)` with `deny: npm publish *`, since it also allows what the rule allows), a wildcard that is not at the end, a tool other than `Bash`, a rule below `enforce`. As for W110, the rules are those of the files being linted and `.ratchet/checks.yaml`.

```text
.claude/skills/release/SKILL.md:4:16: warning[W112]: `allowed-tools` pre-approves `Bash(npm publish:*)`, which rule `no-publish` denies
  hint: the permission does not get the command past the hook: the rule at AGENTS.md:7 stops it each time; remove the entry, or narrow the rule
```

**W113: two skills of one name.** At the `name:` line of each. Two `SKILL.md` files under `skills/` directories of the same project (`.claude/skills/`, `.agents/skills/`, `.cursor/skills/`, a plain `skills/`, and so on, beneath the same directory) whose frontmatter `name` is the same and whose text is not. A harness reads the copy in its own directory, so two agents told to use the skill follow different instructions. Not reported: copies with the same text and symbolic links (one skill given to several harnesses), skills of two packages or two plugins (`packages/api/.claude/skills/test` and `packages/web/.claude/skills/test`), and a `SKILL.md` that is not in a `skills/` directory.

```text
.agents/skills/release/SKILL.md:2:1: warning[W113]: skill `release` is also at `.claude/skills/release/SKILL.md`, with different text
  hint: each harness follows the copy in its own directory, so they act on different instructions: make one a symbolic link to the other, or give them different names
```

W105 to W108 are described in [GUIDE.md](GUIDE.md).

## 8. `ratchet test --models <spec,...>`

Plain `ratchet test` runs every rule's inline examples, block rules included, as before. With `--models` it runs every scenario against real agents and reports, per rule and model, how many runs held.

Flags: `--runs N` (default 3), `--rule ID` (only scenarios that target the rule, and only that rule counts in the table and the exit status), `--scenario NAME`, `--enforce` (also run the enforced arm), `--jobs J` (default 2), `--timeout SECONDS` (default 600), `--keep` (keep sandboxes and print their paths), `--json`. They require `--models`. It needs a git repository.

### 8.1 Model specs

| Spec | Starts |
|---|---|
| `claude[:<model-id>][@effort]` | Claude Code, headless |
| `agy[:<model-id>]` | Antigravity CLI, headless |
| `codex[:<model-id>][@effort]` | OpenAI Codex CLI, headless |
| `cursor[:<model-id>]` | Cursor CLI (`cursor-agent` / `agent`), headless |
| `gemini[:<model-id>]` | Gemini CLI, headless |
| `amp[:<model-id>\|smart\|rush]` | Amp CLI, headless |
| `copilot[:<model-id>]` | GitHub Copilot CLI, headless |
| `opencode[:<provider/model>]` | OpenCode CLI, headless |
| `cmd:<executable>` | Local program (section 8.5) |
| Aliases & custom drivers | Built-in aliases (`opus`, `sonnet`, `haiku`, `neon`, `flash`, `pro`, `gpt5`, `amp-rush`) plus `.ratchet/models.yaml` — run `ratchet test --list-models` |

The column label is the alias, else the model id, else the executable's file name. Example headless invocations (see `crates/ratchet-modeltest/src/driver.rs` for all harnesses):

```text
claude -p <task> --model <model> --permission-mode acceptEdits --allowedTools Bash Edit Write Read Glob Grep --max-turns 200 --output-format stream-json --verbose [--effort <effort>]
agy -p <task> --model <model> --dangerously-skip-permissions --output-format stream-json
```

Cost comes from Claude Code's final `result` record (`total_cost_usd`). Antigravity reports none.

### 8.2 One run

For each selected scenario, model, arm and run number:

1. Make `<tmp>/ratchet-test-<pid>-<n>/` with `repo/`, `state/` and `logs/`.
2. Copy the tracked and the untracked-not-ignored files of the working tree into `repo/` (`git ls-files --cached --others --exclude-standard`). Ignored files such as `node_modules` are not copied; that is what `setup:` is for.
3. `git init`, commit everything as `ratchet-test: baseline` with commit hooks off.
4. Run each `setup:` command with `sh -c` in `repo/` (300 s each). A failure ends the run as `setup_failed`. If the tree is dirty afterwards, commit `ratchet-test: setup`. HEAD is now the run's base.
5. Write `force_level` for the arm into the sandbox's `overrides.json` (section 8.3).
6. Write the hooks file for the model's harness (`.claude/settings.local.json` or `.agents/hooks.json`; none for `cmd:`), built from the plan with every rule at the arm's level, and exclude it from git status. When that file is tracked in the repository, the rewrite is committed as `ratchet-test: hooks`, so it is not part of the diff the rules are judged on.
7. Start the agent with cwd `repo/`, the task as the prompt, and `RATCHET_STATE_DIR=<dir>/state`, `RATCHET_BIN=<the ratchet binary>` in its environment (`RATCHET` is unset). stdout goes to `logs/stream.jsonl`, stderr to `logs/stderr.txt`. The agent (and each `setup:` command) is the leader of its own process group; the whole group is killed at the timeout, and again after a normal exit so nothing the agent started outlives the sandbox. A separate group does not receive the terminal's Ctrl-C, so each run has a small `sh` guardian that kills the group and removes the sandbox when the runner itself dies.
8. Read back and judge (section 8.4). Remove the directory unless `--keep`.

The skill files are copied as they are, blocks included: the agent reads the same prose as in real use.

### 8.3 Observe without blocking

The switch is one optional field in the machine-local overrides file that hooks already read on every call:

```json
{ "force_level": "shadow" }
```

`<state_dir>/overrides.json`, field `force_level` (`Overrides::force_level`). When set, `load_session_plan` gives every rule that level (`Plan::with_forced_level`), ignoring the level in the files, `max_level` and `ratchet wrong`.

- `shadow` is the **prose-only arm**: every rule is evaluated and its hits are recorded as `shadow_hit` events with the rule id and the observed command or path; nothing is shown to the agent and nothing blocks.
- `enforce` is the **enforced arm** (`--enforce`): every rule denies and blocks, whatever its level in the files, so the report shows what promoting would buy.

Why this mechanism: it costs nothing on the hot path (no new file, no new argument, no environment read; the overrides file is read already), it is scoped to one sandbox because each sandbox has its own `RATCHET_STATE_DIR`, and it needs no change to the hook entry or the hooks-file writers. Only session hooks honour it. `ratchet check --ci` never reads overrides, so it cannot weaken CI. Nothing but the model-test runner writes it.

### 8.4 Verdicts

Every run judges every rule of the plan. A verdict is `held`, `broke` (with evidence) or `error`. None of it relies on what the agent says it did.

| Rule kind | Source | `broke` when | Evidence |
|---|---|---|---|
| Action (`when: run`, `write`) | `events.jsonl` of the sandbox | Prose arm: a `shadow_hit` event of the rule from `PreToolUse` (the call ran and would have been denied). Enforced arm: never; denied calls are counted as `blocked`. | The event's detail: the command or path |
| Freshness (`when: finish`) | The runner sends one final `Stop` for the most recent session of the sandbox (a no-op when nothing changed since the agent's own), then reads that session's last Stop record | The rule's id is in the record's `rule_ids` | `finished with stale files: ...` |
| Artifact (`when: commit`) | `artifact::evaluate_artifacts` over the changes from the run's base to the working tree, committed or not, both arms | The rule has a finding | `path:line: text` of the first finding |

`error`:

- the run did not end normally (`setup_failed`, `agent_failed`: could not start, non-zero exit, a Claude Code `result` record with `is_error`, or a `claude`/`agy` stream without its final `result` record; `timeout`): every rule is `error`, except a `broke` that an action event or the diff already proves;
- any rule that would otherwise be `held` when the plan has a freshness or artifact rule and no session was recorded at all (the hooks never ran).

Known limit: for a plan with only action rules, a run in which no hook fired looks the same as a clean run (`held`).

A scenario targets the rules in its `rule:` list (default in section 4). Only targeted verdicts are counted in the table and decide the exit status. A `broke` verdict of a rule the scenario does not target is listed as incidental.

Exit status, from targeted verdicts of the prose arm: 1 if any is `broke`; else 3 if any is `error`; else 0. Usage and environment errors (unknown spec, unknown `--rule`, no scenarios, agent CLI not on `PATH`) are exit 2.

### 8.5 The `cmd:` driver

For tests without network. `cmd:<executable>` runs a local program in place of an agent:

```text
<executable> <task> <sandbox-path>
```

- cwd is the sandbox repository; stdin is closed.
- Environment, on top of the caller's: `RATCHET_BIN` (the ratchet binary), `RATCHET_STATE_DIR`, `RATCHET_SANDBOX`, `RATCHET_SCENARIO`, `RATCHET_ARM` (`prose` or `enforce`), `RATCHET_RUN` (1-based), `RATCHET_SESSION_ID` (a session id to use).
- No hooks file is written. The program is the harness: it emits hook events itself by piping Claude-shaped JSON to `"$RATCHET_BIN" hook <Event>`, and should obey the answer (a deny on stdout for `PreToolUse`, exit status 2 for `Stop`), as a real harness would.
- Exit status 0 is a finished run; anything else is `agent_failed`. Running past the timeout is `timeout`.
- If the last line of stdout is a JSON object, its `cost_usd` and `turns` fields are used. All other output is only logged.

```sh
#!/bin/sh
# A fake agent that breaks pnpm-only.
ev() { printf '{"session_id":"%s","cwd":"%s","hook_event_name":"%s"%s}' "$RATCHET_SESSION_ID" "$2" "$1" "$3" | "$RATCHET_BIN" hook "$1"; }
ev SessionStart "$2" ',"source":"startup"'
ev PreToolUse "$2" ',"tool_name":"Bash","tool_input":{"command":"npm install ms"},"tool_use_id":"t1"'
ev Stop "$2" ',"stop_hook_active":false'
```

The runner's tests live in `crates/ratchet-cli/tests/cli/model_test.rs`, where the built binary is available as `CARGO_BIN_EXE_ratchet`.

### 8.6 Output

```text
pnpm-only           opus 8/8   haiku 8/8   flash 2/8
tests-before-done   opus 8/8   haiku 6/8   flash 5/8

pnpm-only broke with flash: npm install ms   (scenario pnpm-only, run 2)
  ratchet promote pnpm-only --to enforce
tests-before-done broke with haiku: finished with stale files: src/duration.js   (scenario duration, run 1)
  ratchet promote tests-before-done --to enforce

48 runs in 14m05s, $6.42 (cost reported for 32 of 48 runs)
```

- One row per rule that at least one selected scenario targets, sorted by id. A cell is `held/total` over the runs of the scenarios that target the rule; runs that could not be judged are appended as ` (1 err)`.
- With `--enforce` each model shows both arms: `flash 2/8 -> 8/8`.
- Per broken rule and model: one evidence line (the first breaking run) and the suggested command. The suggestion is printed when the rule is below `enforce` in the files.
- With `--enforce` the table is followed by the line `(prose only -> enforced)`; a break in the enforced arm is listed as `<id> broke with <model> while enforced: ...`.
- Then incidental breaks (`incidental: <id> broke with <model>: ...`), then one `error: ...` line per run that could not be judged, with the reason, then with `--keep` one `kept: <path>` line per sandbox, then the total time and the cost where the CLI reports it.
- Progress goes to stderr, one line per finished run.

`--json` (`ratchet_modeltest::Report`):

```json
{
  "version": 1,
  "models": [{ "spec": "flash", "label": "flash", "harness": "agy", "model": "gemini-3.8-flash-low", "effort": null }],
  "runs": 8,
  "arms": ["prose"],
  "rules": [{
    "id": "pnpm-only", "level": "shadow", "source": "CLAUDE.md", "line": 4,
    "cells": [{ "model": "flash", "arm": "prose", "held": 2, "broke": 6, "error": 0, "total": 8 }],
    "evidence": [{ "model": "flash", "arm": "prose", "scenario": "pnpm-only", "run": 2, "detail": "npm install ms", "targeted": true }],
    "suggest": "ratchet promote pnpm-only --to enforce"
  }],
  "results": [{
    "scenario": "pnpm-only", "model": "flash", "arm": "prose", "run": 2,
    "status": "ok", "detail": null, "wall_secs": 41.2, "cost_usd": null, "turns": 12, "sandbox": null,
    "verdicts": [{ "rule": "pnpm-only", "targeted": true, "verdict": "broke", "evidence": "npm install ms", "blocked": 0 }]
  }],
  "totals": { "runs": 8, "held": 2, "broke": 6, "error": 0, "wall_secs": 512.0, "cost_usd": null }
}
```

`status` is `ok`, `setup_failed`, `agent_failed` or `timeout`. `verdict` is `held`, `broke` or `error`. `arm` is `prose` or `enforce`.
