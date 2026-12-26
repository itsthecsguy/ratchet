# Ratchet architecture

Rust, one binary (`ratchet`), one short-lived process per hook, no daemon.
Product: "Typecheck your skills" (README.md). Rules live in typed blocks of the guidance markdown and, optionally, in `.ratchet/checks.yaml`; the contract for the block format, `ratchet lint` and `ratchet test --models` is `docs/SKILL-FORMAT.md`. Build with `cargo build --release` / `cargo test --workspace`; end to end with `scripts/e2e.sh`.

The loop and where it lives:

| Step | Command | Code |
|---|---|---|
| write | (an editor) | block grammar: `crates/ratchet-syntax/src/skill.rs`; types: `crates/ratchet-core/src/skill.rs` |
| lint | `ratchet lint` | `crates/ratchet-cli/src/lint/` |
| test | `ratchet test`, `ratchet test --models` | `crates/ratchet-cli/src/commands/fixtures.rs` (`run_fixtures`); `ratchet-modeltest` |
| enforce | `ratchet promote`, hooks, `ratchet check --ci` | `crates/ratchet-io/src/plan.rs` (`set_rule_level`), `ratchet-hook`, `crates/ratchet-cli/src/commands/check.rs` |

## Crates

| Crate | Responsibility | Depends on |
|---|---|---|
| `ratchet-core` | Pure logic, no IO: shared types, action matching, artifact line/diff evaluation, freshness decision, Stop decision, message rendering | none first-party |
| `ratchet-shell` | Pure shell lexer producing `core::SimpleCommand` | core |
| `ratchet-syntax` | Pure parsers: strict `checks.yaml` to `Plan`, YAML writer, level edits, no-weaken diff, guidance sentence splitting; the skill scanner, block grammar, shorthand to `Rule`, scenarios and in-block level edits (`skill.rs`) | core |
| `ratchet-io` | Impure: `git` children, state directory, JSONL logs, settings.local.json, guidance file discovery (`skills.rs`), the merged plan and its cache (`plan.rs`), the checked-out branch read from git's files (`branch.rs`), watchdog | core, syntax |
| `ratchet-hook` | Hook event handlers with the exit discipline | core, shell, syntax, io |
| `ratchet-modeltest` | `ratchet test --models`: model specs, agent drivers (Claude Code, Antigravity, Codex, Cursor, Gemini, Amp, Copilot, OpenCode, `cmd:`, custom `.ratchet/models.yaml`), sandboxes, verdicts, report | core, syntax, shell, io |
| `ratchet-cli` | The `ratchet` binary (clap); `hook` is dispatched before clap; `lint/` is `ratchet lint` | all |

Every crate has `#![forbid(unsafe_code)]`. Output is deterministic (BTreeMap/BTreeSet, sorted lists). Workspace dependencies are declared in the root `Cargo.toml`.

A package is named after its folder, except one: the package in `crates/ratchet-core` is `ratchet-rules-core` (`cargo test -p ratchet-rules-core`). The code calls it `ratchet_core` all the same.

## Shared types (`crates/ratchet-core/src/types/`, re-exported at the crate root)

- Rules: `Level {Shadow<Warn<Ask<Enforce}`, `OpaquePolicy {Allow<Ask<Deny}`, `Kind {Action, Artifact, Freshness}`, `Provenance {source, quote, line}`, `Scope {paths, exclude}`, `Rule {id, kind, level, from, scope, message, fix, spec, tests, demote_reason, max_level, fail_closed, on_opaque, locked}`, `RuleSpec {Action(ActionSpec), Artifact(ArtifactCheck), Freshness(FreshnessSpec)}`, `ActionSpec {matcher: ActionMatch, suggest}`, `ActionMatch {program, subcommand, flags, pattern, write, read, tool, content_pattern, unless, on_branch}`, `ArtifactCheck {Line(LineCheck{pattern}), Diff(DiffCheck{modified_or_deleted, added, existed_at}), Command(CommandCheck{command, timeout_secs}), Unsupported{check_type}}`, `FreshnessSpec {changed, commands, accept_scoped, capture_exit, max_blocks, before}` with `block_limit`, `Fixtures {None, Action{matching,no_match}, Snippets{invalid,valid}, Diff(Vec<DiffFixture>), Trace(Vec<TraceFixture>)}`, `Expect`, `TraceStep {Edit, Run, Stop}`, `Plan {version, rules, source_hash, replaces_personal}` with `rule`, `rules_of`, `max_level`, `stamp`, `with_overrides`.
- Shell: `SimpleCommand {program, program_raw, args, env, text, depth, piped, status_masked, operator_after}`, `Operator`, `ToolCall {Bash, Write, Other}` with `ToolCall::from_payload`.
- Changes: `ChangeSet {base, head, files}`, `FileChange {path, status, old_path, lines, change_hash, pre_session, binary}`, `ChangedLine {line, text}`, `FileStatus`.
- Results: `Finding {rule_id, kind, level, message, fix, source, source_line, quote, path, line, observed, heuristic}`, `sort_findings`, `Decision {Allow, Warn{lines}, Deny{reason}}`, `StopOutcome {Allow, Block{message}}`, `StopDecision {outcome, user_lines, newly_warned, block_key, block_keys}`.
- Hooks: `HookEventName`, `HookCommon`, `SessionStartInput`, `PreToolUseInput`, `PostToolUseInput`, `PostToolUseFailureInput`, `StopInput`, `HookEvent::parse`, `HookOutput {exit_code, stdout, stderr}` with `silent`, `deny`, `system_message`, `stop_block`, `HandlerSpec {event, matcher, if_filter, is_async, timeout_secs}`.
- State: `SessionRecord {session_id, base, started_at, started_at_ms, late}`, `TestEvidence {ts, command, family, success, scoped, masked, piped, inferred_from_output, head, digests}` with `proves`, `StopRecord`, `SessionEntry {Base, Evidence, Stop, Warned, Rebase}`, `SessionState::from_entries`, `Event {ts, kind, session_id, surface, rule_id, detail, duration_ms}`, `EventKind {Violation, Ask, Warn, ShadowHit, Approved, FailOpen, Deferral, Dispute, SlowHook}`, `Overrides {wrong, tripped_sessions, disabled}`.
- Constants: `DENY_MAX_BYTES` 600, `STOP_MAX_BYTES` 1500, `MAX_FINDINGS_PER_MESSAGE` 5, `MAX_CHECKS_BYTES`, `BREAKER_THRESHOLD` 3, `BREAKER_DISABLE_SESSIONS` 3, `MAX_CHANGED_FILES_AT_STOP` 200, `MAX_APPEND_BYTES` 4096.

## Public signatures by file

`crates/ratchet-core/src/stop.rs`
```rust
pub struct StopContext<'a> { stop_hook_active, digest, rule_digests, blocked_keys, warned, last_assistant_message, max_blocks, chain_blocks }
pub fn ends_with_question(last_assistant_message: Option<&str>) -> bool;
pub fn block_keys(enforce_findings: &[Finding], rule_digests: &BTreeMap<String, String>, fallback: &str) -> Vec<String>; // one "<rule>@<digest of the rule's in-scope changes>" per rule
pub fn decide_stop(findings: &[Finding], ctx: &StopContext<'_>) -> StopDecision;
```

`crates/ratchet-core/src/action.rs`
```rust
pub fn rule_matches_commands(rule: &Rule, commands: &[SimpleCommand]) -> bool;
pub fn rule_matches_write(rule: &Rule, path: &str) -> bool;
pub fn evaluate_command(plan: &Plan, commands: &[SimpleCommand]) -> Vec<Finding>;
pub fn evaluate_write(plan: &Plan, tool: &str, path: &str) -> Vec<Finding>;
pub fn decide_action(findings: &[Finding], already_warned: &BTreeSet<String>) -> Decision;
pub fn pre_tool_use_handlers(plan: &Plan) -> Vec<HandlerSpec>;
```

`crates/ratchet-shell/src/lib.rs`
```rust
pub fn parse(command_line: &str) -> Vec<SimpleCommand>;
pub fn split_words(s: &str) -> Vec<String>;
pub fn basename(program: &str) -> &str;
```

`crates/ratchet-core/src/artifact.rs`
```rust
pub fn scope_matches(scope: &Scope, path: &str) -> bool;
pub fn any_glob_matches(globs: &[String], path: &str) -> bool;
pub fn line_rule_matches(rule: &Rule, text: &str) -> bool;
pub fn diff_rule_fails(rule: &Rule, fixture: &DiffFixture) -> bool;
pub fn evaluate_artifacts(plan: &Plan, changes: &ChangeSet) -> Vec<Finding>;
```

`crates/ratchet-core/src/freshness.rs`
```rust
pub struct TestRun { family, command, scoped, masked, piped, may_not_run, capture }
pub fn classify_test_run(commands: &[SimpleCommand], families: &[String]) -> Option<TestRun>;
pub fn scope_digest(changes: &ChangeSet, include: &[String], exclude: &[String]) -> String;
pub fn evidence_for(plan: &Plan, commands: &[SimpleCommand], success: bool, changes: &ChangeSet, ts: u64) -> Option<TestEvidence>;
pub fn evidence_with_output(plan: &Plan, commands: &[SimpleCommand], success: bool, streams: &[&str], changes: &ChangeSet, ts: u64) -> Option<TestEvidence>;
pub fn evidence_with_unknown_exit(plan: &Plan, commands: &[SimpleCommand], success: bool, streams: &[&str], changes: &ChangeSet, ts: u64) -> Option<TestEvidence>; // the harness reported no exit status: every run is masked, the output decides
pub fn evidence_with_captured_exit(plan: &Plan, commands: &[SimpleCommand], success: bool, streams: &[&str], changes: &ChangeSet, ts: u64) -> Option<TestEvidence>; // `capture_exit` read the status: a failure summary outweighs a 0
pub fn evaluate_freshness(plan: &Plan, changes: &ChangeSet, evidence: &[TestEvidence]) -> Vec<Finding>;
pub fn trace_fails(rule: &Rule, fixture: &TraceFixture, lex: &dyn Fn(&str) -> Vec<SimpleCommand>) -> bool;
pub fn evidence_handlers(plan: &Plan) -> Vec<HandlerSpec>;
```

`crates/ratchet-core/src/testoutput.rs`
```rust
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub enum OutputVerdict { Pass, Fail, Unknown }
pub enum Capture { Tail, Filtered }
pub fn tail(text: &str) -> &str;
pub fn strip_ansi(text: &str) -> String;
pub fn recognise(streams: &[&str], capture: Capture) -> OutputVerdict;
```
The exit status decides a test run wherever it was seen. For a masked run that did start (`pnpm test 2>&1 | tail -15`, `|| true`, `;`, `&`, a `trap` that sets an action anywhere on the line; not `SimpleCommand::conditional`) on a command line that exited 0, `evidence_with_output` asks `recognise`: `Pass` (an explicit summary with at least one test and no failure marker in the last 64 KiB of each stream, ANSI removed) sets `inferred_from_output` and `TestEvidence::proves` accepts it; `Fail` (any failure marker) records `success: false`; `Unknown` leaves the record masked. `Capture::Filtered` (a later pipeline stage other than a plain `tail`, `cat` or `tee`) only believes summaries that name their own failures: node:test `pass N` with `fail 0`, pytest's count line, and the jest / vitest suite and test lines together.

`crates/ratchet-core/src/render.rs`
```rust
pub fn render_template(template: &str, vars: &BTreeMap<&str, String>) -> String;
pub fn sanitize(s: &str) -> String;
pub fn truncate_bytes(s: &str, max: usize) -> String;
pub fn source_ref(source: &str, line: Option<u32>) -> String;
pub fn render_deny(finding: &Finding) -> String;            // <= 600 bytes
pub fn render_stop_block(findings: &[Finding]) -> String;   // <= 1500 bytes, <= 5 findings
pub fn render_warn_line(finding: &Finding) -> String;
pub fn render_question_line(rule_id: &str) -> String;
pub fn render_still_open_line(findings: &[Finding]) -> String;
pub fn render_deferral_line(what: &str, reason: &str, ci: bool) -> String;
pub fn render_label(not_evaluated: usize) -> String;
```

`ratchet-syntax`
```rust
// checks.rs
pub struct Diagnostic { severity: Severity, rule_id: Option<String>, message: String }
pub struct Parsed { plan: Plan, warnings: Vec<Diagnostic> }
pub fn hash_checks(bytes: &[u8]) -> String;                 // implemented
pub fn parse_checks(bytes: &[u8]) -> Result<Parsed, Vec<Diagnostic>>;
pub fn verify_quotes(plan: &mut Plan, read_source: &dyn Fn(&str) -> Option<String>) -> Vec<Diagnostic>;
pub fn render_checks(rules: &[Rule], left_as_prose: &[String]) -> String;
pub fn set_level(text: &str, id: &str, level: Level, reason: Option<&str>) -> Result<String, Diagnostic>;
// guidance.rs
pub struct Sentence { source, line, text, heading, normative, hedged }
pub fn split_frontmatter(text: &str) -> (Option<&str>, &str, u32);
pub fn split_sentences(source: &str, text: &str) -> Vec<Sentence>;
// weaken.rs
pub struct Weakening { rule_id, what, declared }
pub fn weakenings(base: &Plan, head: Option<&Plan>) -> Vec<Weakening>;
```

`ratchet-io`
```rust
// paths.rs
pub const CHECKS_FILE: &str = ".ratchet/checks.yaml";
pub const SETTINGS_LOCAL_FILE: &str = ".claude/settings.local.json";
pub fn repo_root(cwd: &Path) -> Option<PathBuf>;
pub fn repo_id(root: &Path) -> String;
pub fn state_dir(root: &Path) -> PathBuf;
pub fn checks_path(root: &Path) -> PathBuf;                 // implemented
pub fn settings_local_path(root: &Path) -> PathBuf;         // implemented
pub fn hook_binary_path() -> PathBuf;
pub fn repo_relative(root: &Path, cwd: &Path, path: &str) -> Option<String>;
// git.rs
pub fn head(root: &Path, deadline: Instant) -> Result<Option<String>>;
pub fn is_ancestor(root: &Path, ancestor: &str, descendant: &str, deadline: Instant) -> Result<bool>;
pub fn merge_base(root: &Path, a: &str, b: &str, deadline: Instant) -> Result<String>;
pub fn rewritten_from(root: &Path, base: &str, head: &str, deadline: Instant) -> Result<bool>; // HEAD's reflog: commit, amend, reset only
pub fn session_changes(root: &Path, base: &str, session_started_at: Option<u64> /* Unix ms */, deadline: Instant) -> Result<ChangeSet>;
pub fn range_changes(root: &Path, base: &str, head: &str, rules: &CompiledArtifactSet, deadline: Instant) -> Result<ChangeSet>; // lines only of the files `rules` reads
pub fn show_file(root: &Path, rev: &str, path: &str, deadline: Instant) -> Result<Option<Vec<u8>>>;
pub fn list_tree(root: &Path, rev: &str, paths: &[&str], deadline: Instant) -> Result<Vec<TreeFile>>;
pub fn show_listed(root: &Path, tree: &[TreeFile], path: &str, deadline: Instant) -> Result<Option<Vec<u8>>>; // None: not in the commit; an error: there, and git cannot read it
pub fn parse_diff(diff: &[u8]) -> Vec<FileChange>;
// state.rs
pub fn now_secs() -> u64;                                   // implemented
pub fn append_event(state_dir: &Path, event: &Event) -> Result<()>;
pub fn read_events(state_dir: &Path) -> Result<Vec<Event>>;
pub fn append_session(state_dir: &Path, session_id: &str, entry: &SessionEntry) -> Result<()>;
pub fn load_session(state_dir: &Path, session_id: &str) -> Result<SessionState>;
pub fn list_sessions(state_dir: &Path) -> Result<Vec<String>>;
pub fn prune_sessions(state_dir: &Path, max_age_days: u64) -> Result<usize>;
pub fn load_overrides(state_dir: &Path) -> Overrides;
pub fn save_overrides(state_dir: &Path, overrides: &Overrides) -> Result<()>;
pub fn breaker_tripped(state_dir: &Path, session_id: &str) -> bool;
pub fn record_fail_open(state_dir: &Path, session_id: &str, surface: &str, reason: &str, dedup: Option<&str> /* tool_use_id */);
pub fn note_config_problem(state_dir: &Path, session_id: &str, surface: &str, detail: &str) -> bool; // invalid checks.yaml: one event per session, never a breaker count
pub fn take_label(state_dir: &Path, session_id: &str) -> Option<usize>;
pub fn remove_state(state_dir: &Path) -> Result<()>;
// settings.rs
pub struct SyncReport { changed, handlers, sync_handlers, stamp }
pub fn handlers_for(plan: &Plan) -> Vec<HandlerSpec>;
pub fn apply_hooks_block(settings: &Value, handlers: &[HandlerSpec], binary: &str, stamp: &str) -> Value;
pub fn strip_hooks_block(settings: &Value) -> Value;
pub fn find_stamp(settings: &Value) -> Option<String>;
pub fn sync_hooks(root: &Path, plan: &Plan, binary: &Path) -> Result<SyncReport>;
pub fn remove_hooks(root: &Path) -> Result<bool>;
pub fn installed_stamp(root: &Path) -> Result<Option<String>>;
pub fn ensure_local_exclude(root: &Path) -> Result<bool>;
// plan.rs
pub struct Loaded { plan: Plan, warnings: Vec<Diagnostic>, origins, scenarios }   // origins: rule id -> sidecar | block { file, line }
pub fn load_plan(root: &Path) -> Result<Option<Loaded>>;                     // checks.yaml rules + block rules, strict; refreshes the cache
pub fn load_sidecar(root: &Path) -> Result<Option<Loaded>>;                             // checks.yaml rules only (for lint)
pub fn load_plan_at(root, rev, tree, read_source, deadline) -> Result<Option<Loaded>>; // the plan of a commit, read from git (CI)
pub fn load_session_plan(root: &Path, state_dir: &Path) -> Result<SessionPlan>; // hooks: from the cache; Missing | Invalid(why) | Ready { plan, skipped }
pub fn set_rule_level(root: &Path, id: &str, level: Level, reason: Option<&str>) -> Result<String>;                                                // promote / demote: edits checks.yaml or the block
pub fn warm_cache(root: &Path, state_dir: &Path) -> Result<()>;
pub fn plan_from_bytes(bytes: &[u8], read_source: &dyn Fn(&str) -> Option<String>) -> Result<Loaded>;
// watchdog.rs
pub fn arm(deadline: Duration, on_expire: Box<dyn FnOnce() + Send + 'static>);
```

`crates/ratchet-hook/src/lib.rs`
```rust
pub const MAX_STDIN_BYTES: usize;
pub fn deadline_for(event: HookEventName) -> Duration;      // implemented: 200/100/500/1000 ms
pub fn main_entry(event: &str, args: &[String]) -> !;
pub fn handle(event: HookEventName, stdin: &[u8], stamp: Option<&str>) -> HookOutput;
pub struct Ctx<'a> { root, state_dir, plan, deadline }
pub fn session_start(ctx: &Ctx<'_>, input: &SessionStartInput) -> anyhow::Result<HookOutput>;
pub fn pre_tool_use(ctx: &Ctx<'_>, input: &PreToolUseInput) -> anyhow::Result<HookOutput>;
pub fn post_tool_use(ctx: &Ctx<'_>, input: &PostToolUseInput) -> anyhow::Result<HookOutput>;
pub fn post_tool_use_failure(ctx: &Ctx<'_>, input: &PostToolUseFailureInput) -> anyhow::Result<HookOutput>;
pub fn stop(ctx: &Ctx<'_>, input: &StopInput) -> anyhow::Result<HookOutput>;
```

`ratchet-cli`: `lib.rs` holds the clap `Command` enum (`setup`, `init`, `sync`, `audit`, `add`, `propose`, `try`, `promote`, `demote`, `wrong`, `status`, `show`, `log`, `doctor`, `git-hook`, `ci`, `off`, `on`, `uninstall`, `lint`, `test`, `check`, `completions`, `hook`); `commands::run(Command) -> Result<i32>`. `check --ci` exits 0 clean, 1 findings, 3 could not evaluate. The template catalogue, built-in packs and toolchain detection live in this crate.

## Data flow

- PreToolUse: `HookEvent::parse` -> `ToolCall::from_payload` -> Bash: `ratchet_shell::parse` -> `action::evaluate_command`; write tools: `paths::repo_relative` -> `action::evaluate_write` -> `action::decide_action` -> `HookOutput`.
- PreToolUse, `on_branch` and `before`: findings of `on_branch` rules go through `core::branch::retain_on_branch`, which follows the line's switches and asks `io::branch::Checkouts` for the rest (files only; `git` for a reftable repository). `freshness::gated_commands` picks the commands a finish rule comes `before`; only when there is one, `stop::gated_findings` compares the session's changes with its test runs as Stop does, under a longer deadline (`runtime::gate_deadline`: 600 ms for `git`, 750 ms in all).
- PostToolUse / PostToolUseFailure (Bash): `ratchet_shell::parse` -> `git::session_changes` -> `freshness::evidence_with_output` (streams: `tool_response.stdout`, `stderr`; none on failure), or `freshness::evidence_with_unknown_exit` when an adapter set `ratchet_exit_status_unknown` on the translated response (Codex, a `PostToolUse` with neither an error nor an exit status) -> `state::append_session(Evidence)`.
- Stop: `state::load_session` -> `git::session_changes` -> `artifact::evaluate_artifacts` + `freshness::evaluate_freshness` -> `stop::decide_stop` (digest = `freshness::scope_digest(changes, &[], &[])`) -> `HookOutput`, then `append_session(Stop)`.
- Every hook: `plan::load_session_plan` reads `<state_dir>/plan.cache.json`, stats each recorded input, and rebuilds (discover, scan, compile leniently) only when one changed; then `overrides.json` is applied (`ratchet wrong`, `force_level`).
- CI: `plan::load_plan_at(merge_base)` and `plan::load_plan_at(head)` (checks.yaml plus the rule blocks of the scanned files at that commit, via `git ls-tree` / `git cat-file`); `git::range_changes(merge_base, head)` -> `CompiledArtifactSet::evaluate_changes` with the base plan (a patch of only the files a line rule reads, the rest from `git diff --raw`); `weaken::weakenings(base, head)`.
- Lint: `skills` discovery (or the path arguments) -> `skill::parse_skill_file` / `compile_file` -> per-rule examples through `commands::example_hit` -> diagnostics sorted by file, line, column, code.
- Model test: `load_plan` -> for each scenario x model x arm x run: `sandbox::prepare_at` (copy, baseline commit, `setup:`, `force_level`, hooks file) -> `driver::run_agent_guarded` -> `verdict::judge` (events, last Stop record, `evaluate_artifacts` over the sandbox diff) -> `report`.

## checks.yaml to model mapping

As in `examples/ts-service/.ratchet/checks.yaml`. `match: {program, subcommand, flags, pattern, write, read, tool, content_pattern, unless, on_branch}` -> `ActionMatch`; `suggest` -> `ActionSpec::suggest`; `scope: {paths, exclude}` -> `Rule::scope`; `check: {line: {pattern}}`, `check: {diff: {modified_or_deleted, added, existed_at: base}}`, `check: {command: ...}` (with optional `timeout_secs`) -> `ArtifactCheck::Command` (executed at Stop and in `ratchet check`); `check: {ast}` -> `ArtifactCheck::Unsupported` (skipped with a warning; `ci:` accepted and ignored); `when: {changed}` + `require: {commands, accept_scoped, capture_exit, max_blocks, before}` -> `FreshnessSpec` (and `scope.paths = when.changed`); `message`, optional `fix`, optional `reason` -> `demote_reason`; `tests` -> `Fixtures` by shape (`match`/`no_match`, `invalid`/`valid`, list with `base|modified|deleted|added` + `expect`, list with `trace` + `expect`).

## State on disk

State directory: `$RATCHET_STATE_DIR/<repo-id>` (tests), else `$XDG_STATE_HOME/ratchet/<repo-id>`, else `~/.local/state/ratchet/<repo-id>`; `<repo-id>` = first 16 hex of SHA-256 of the canonical repo root.

```text
events.jsonl                 one Event per line: {"ts","kind","session_id","surface","rule_id","detail","duration_ms"?}
                             kind: violation | ask | warn | shadow_hit | approved | fail_open | deferral | dispute | slow_hook
overrides.json               {"wrong":[ids],"tripped_sessions":n,"disabled":bool,"force_level":level?}   force_level: model-test sandboxes only
plan.cache.json              the compiled plan with a stamp (mtime, size) per input file and directory; see docs/SKILL-FORMAT.md section 6
plan.lock                    process id of the one hook that compiles a changed plan, while others wait for it; see docs/SKILL-FORMAT.md section 6
plan.failed                  process id of the last hook that could not write the plan it compiled, as on a full disk; removed when a plan is written
sessions/<session-id>.jsonl  SessionEntry lines, tagged by "type":
                               {"type":"base","session_id","base","started_at","started_at_ms","late"}
                               {"type":"evidence","ts","command","family","success","scoped","masked","piped","inferred_from_output","head","digests":{rule:digest}}
                               {"type":"stop","ts","digest","rule_ids","blocked","block_key","block_keys","continued"?}
                               {"type":"warned","key"}      key: rule id | "label" | "deferral:<reason>"
                               {"type":"rebase","base","ts"}
sessions/<session-id>.warned keys known to be among the "warned" lines, so that a notice already shown costs no read of the session file
sessions/<session-id>.fail   one byte per internal error that let a call through; >= 3 bytes = breaker tripped (one stat)
sessions/<session-id>.open   one line per fail-open not yet labelled
manifest.json                what init/sync wrote, for uninstall
```

Beside the state directories, one folder for the repositories of all of them, `git-index/`:

```text
<repo-id>-<mtime>-<size>     copy of the git index of that state, in which no file is in doubt; made where the real one has git read many unchanged files for every diff, as in a fresh clone or worktree, or in a checkout that was copied. git diffs on it; the real index is neither written nor locked
<repo-id>-noted              name of the state whose diff read many unchanged files that nothing pointed to before: the next hook has git refresh the copy first. After that, the name and time of the copy
<repo-id>-failed             git could not make or read a copy, or had no time to: then the milliseconds that hook had. For a minute no hook of that repository tries it again, except one with more time
```

A call that makes a copy removes those nobody needs: older ones of its own repository except the newest, and those of other repositories after 14 days, since a worktree that is gone never asks again.

Appends are single `O_APPEND` writes of at most 4 KB, no locks; a torn last line is ignored. The evidence log is the `evidence` entries of the session file.

## The hooks block (`.claude/settings.local.json`)

Plain JSON has no comments, so the marker and the stamp are carried in `args`. A handler is Ratchet's when `type == "command"`, `args[0] == "hook"` and `args` contains `--stamp`; the stamp is the first 16 hex of `Plan.source_hash` (the `checks.yaml` SHA-256 when no file has a rule block; otherwise a hash over `checks.yaml` and every file with a rule block). Other keys and handlers are left untouched.

The stamp covers the rules, not the binary. A hook whose `--stamp` is not the plan's re-syncs the local block (`auto_resync_hooks`). A block with the right stamp that an older version of Ratchet wrote is compared once per harness per plan cache with what this version writes and rewritten when it differs (`harness::refresh_local_hooks`, `PlanCache::hooks_checked`; docs/SKILL-FORMAT.md section 6). Neither rewrites committed `--shared` hooks.

```json
{
  "hooks": {
    "SessionStart": [ { "hooks": [ { "type": "command", "command": "/abs/ratchet", "args": ["hook", "SessionStart", "--stamp", "0123456789abcdef"], "timeout": 2 } ] } ],
    "PreToolUse": [ { "matcher": "Bash", "hooks": [ { "type": "command", "command": "/abs/ratchet", "args": ["hook", "PreToolUse", "--stamp", "0123456789abcdef"], "if": "Bash(npm *)", "timeout": 1 } ] } ],
    "PostToolUse": [ { "matcher": "Bash", "hooks": [ { "type": "command", "command": "/abs/ratchet", "args": ["hook", "PostToolUse", "--stamp", "0123456789abcdef"], "if": "Bash(pnpm *)", "timeout": 2 } ] } ],
    "PostToolUseFailure": [ { "matcher": "Bash", "hooks": [ { "...": "same shape" } ] } ],
    "Stop": [ { "hooks": [ { "type": "command", "command": "/abs/ratchet", "args": ["hook", "Stop", "--stamp", "0123456789abcdef"], "timeout": 10 } ] } ]
  }
}
```

Shadow-only handlers add `"async": true`. Events are registered only when a rule needs them. The binary always does the full match; `if` is only a filter.

## Hook contracts (verified against https://code.claude.com/docs/en/hooks, 2026-11-26)

Stdin, all events: `session_id`, `transcript_path`, `cwd`, `permission_mode`, `hook_event_name` (also `prompt_id`; subagents add `agent_id`, `agent_type`).

- `PreToolUse`: `tool_name`, `tool_input`, `tool_use_id`. Bash `tool_input`: `command`, `description`, `timeout`, `run_in_background`. Write: `file_path`, `content`. Edit: `file_path`, `old_string`, `new_string`, `replace_all`.
- `PostToolUse`: `tool_name`, `tool_input`, `tool_response`, `tool_use_id`, `duration_ms`. Bash `tool_response` is `{stdout, stderr, interrupted, isImage}`: NO exit code field. Success is inferred from which event fired.
- `PostToolUseFailure`: `tool_name`, `tool_input`, `tool_use_id`, `error` (Bash: `"Exit code 1\n..."`), `is_interrupt`, `duration_ms`.
- `SessionStart`: `source` (`startup` | `resume` | `clear` | `compact` | `fork`), `model` (optional).
- `Stop`: `stop_hook_active` ("true when Claude Code is already continuing as a result of a stop hook"), `last_assistant_message`, `background_tasks`, `session_crons`. The harness caps consecutive stop-hook continuations at 8.

Output:

- Exit 0: JSON on stdout is applied; stderr is not shown to the model. Exit 2: blocking, stderr is the message. Any other code: non-blocking "hook error" notice (never used by Ratchet).
- PreToolUse deny (exit 0): `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"..."}}`. `permissionDecision` values: `allow`, `deny`, `ask`, `defer`; `deny` wins.
- Stop block: exit 2 with the message on stderr (what Ratchet uses), or `{"decision":"block","reason":"..."}` on exit 0.
- User-only line: top-level `{"systemMessage":"..."}` on exit 0 (sync hooks only; an async hook's `systemMessage` is not shown to the user).
- `additionalContext`, `systemMessage` and plain stdout are capped at 10,000 characters.

Settings shape: `hooks.<Event>[] = { "matcher": "<tool>", "hooks": [ handler ] }`; handler fields `type` (`"command"`), `command`, `args` (present = exec form, no shell, each element one argument), `if` (permission-rule syntax such as `"Bash(rm *)"` or `"Edit(*.ts)"`; exactly one rule, no `&&`/`||`/list; tool events only), `timeout` (seconds), `async` (`true` = background; cannot block; `permissionDecision`/`decision` have no effect).

## Harnesses

Claude Code is the native contract: the handlers in `crates/ratchet-hook/src/lib.rs` read and answer its shapes. A second harness is an adapter around them, selected by `--harness <name>` on the hook command (`Options::harness`, default `Harness::Claude`).

Antigravity CLI (`agy`, probed live on 1.5.18):

- `crates/ratchet-hook/src/antigravity.rs`: `handle(event, stdin, options)` = `translate_input` (camelCase payload -> Claude-shaped JSON) -> `handle_claude` -> `translate_output`. Also `command_succeeded(artifact_dir, step)`, `step_result(artifact_dir, step) -> (exit code, output tail)` and `exit_code(output_txt)`.
- `crates/ratchet-io/src/antigravity.rs`: `HOOKS_FILE` (`.agents/hooks.json`), `HOOK_NAME` (`ratchet`), `SHELL_TOOL`, `FILE_TOOLS`, `hooks_entry(plan, binary, stamp)`, `apply_entry`, `find_stamp`, `find_binaries`, `sync_hooks`, `remove_hooks`, `installed_stamp`, `installed_binaries`, `detected`, `created_by_ratchet`. State markers: `agy-hooks-created`, `agy-hooks-dir-created`, `agy-hooks.orig`. `manifest.json` gains `antigravity` and `antigravity_exclude_line_added`.
- `ratchet-cli`: `--harness claude|antigravity|all` on `init` and `sync` (`commands/harness.rs::targets`).

Input mapping:

| Antigravity | Internal |
|---|---|
| `conversationId` | `session_id` |
| `cwd` (else `workspacePaths[0]`) | `cwd` |
| `toolCall.name == "run_command"`, `args.CommandLine` | `Bash`, `tool_input.command` |
| `write_file`, `edit_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`, `sed_file`; `args.Path`, else `TargetFile`, else `AbsolutePath` | `Write`, `tool_input.file_path` (made repo-relative by the handler) |
| `toolCall.id` | `tool_use_id` |
| PostToolUse + `<artifactDirectoryPath>/.system_generated/steps/<stepIdx>/output.txt` header line `Command exited with code 0.` | `PostToolUse` |
| PostToolUse, any other code, or file / line missing | `PostToolUseFailure` (no evidence of a pass) |
| Stop `executionNum > 0` (`continuationActive` is always false in 1.5.18) | `stop_hook_active: true` |

`output.txt` is `Created At:`, `Completed At:`, the exit line, a blank line, `Command output:`, then the command's output. Only the lines before `Command output:` are read for the exit status; the end of the body after it (at most 64 KiB) becomes `tool_response.stdout` of the translated event, which decides a piped or masked test run.

Output mapping (always exit 0, stderr empty):

| Outcome | stdout |
|---|---|
| PreToolUse pass, warn, shadow, any error | empty |
| PreToolUse deny | `{"decision":"deny","reason":"..."}` |
| Stop block | `{"decision":"continue","reason":"..."}` |
| everything else | empty |

Differences that shape the adapter:

- No argument filter: `matcher` is a full-match regex on the tool name, so the shell gate runs on every `run_command`; one sync handler per event serves every rule (no `--pattern`, no `--async`).
- PreToolUse fails closed in the harness: a non-zero exit, a timeout, non-JSON stdout and `{}` all block the call. The exit discipline (silent exit 0 on every error, the watchdog) is therefore load-bearing here; the handler timeout is 5 s against an internal deadline of 100 ms.
- No user-only channel: `systemMessage` output is dropped. Warn hits, fail-opens and config problems are already in `events.jsonl`.
- No last assistant message: the question heuristic does not run.
- The command is a shell string run by `sh -c` with cwd `<workspace>/.agents`: the binary path is absolute and single-quoted.

The hooks entry (events registered as in the Claude block: PreToolUse on `run_command` when a command action rule exists, on the file tools when a path-write rule exists, PostToolUse when a freshness rule exists, SessionStart and Stop when an artifact or freshness rule exists):

```json
{
  "ratchet": {
    "SessionStart": [ { "command": "'/abs/ratchet' hook SessionStart --harness antigravity --stamp 0123456789abcdef", "timeout": 5 } ],
    "PreToolUse": [
      { "matcher": "run_command", "hooks": [ { "type": "command", "command": "'/abs/ratchet' hook PreToolUse --harness antigravity --stamp 0123456789abcdef", "timeout": 5 } ] },
      { "matcher": "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|sed_file", "hooks": [ { "...": "same shape" } ] }
    ],
    "PostToolUse": [ { "matcher": "run_command", "hooks": [ { "...": "same shape" } ] } ],
    "Stop": [ { "command": "'/abs/ratchet' hook Stop --harness antigravity --stamp 0123456789abcdef", "timeout": 15 } ]
  }
}
```

Measured on a copy of `examples/orders-service` (five block rules, no checks.yaml; release build, Linux, i7-1185G7; 200 `ratchet hook PreToolUse` processes per row, timed from outside so process start is included; second of two rounds; `ratchet --version` alone: mean 1.69 ms, worst 2.29 ms):

| Path | Call | Mean | p50 | Worst |
|---|---|---|---|---|
| Claude | allowed (`pnpm add zod`) | 2.32 ms | 2.28 ms | 3.76 ms |
| Claude | denied (`npm install zod`) | 2.36 ms | 2.35 ms | 3.10 ms |
| Antigravity (cwd `.agents/`) | allowed | 2.28 ms | 2.27 ms | 3.08 ms |
| Antigravity | denied | 1.96 ms | 2.24 ms | 2.81 ms |
| Claude | allowed, plan cache deleted before every call | 4.58 ms | 4.56 ms | 6.03 ms |
| Antigravity | allowed, plan cache deleted before every call | 4.66 ms | 4.63 ms | 5.67 ms |

## Skill format ("Typecheck your skills")

Contract: `docs/SKILL-FORMAT.md`. Rules may live in ```` ```rule ```` blocks of the guidance files as well as in `.ratchet/checks.yaml`; ```` ```scenario ```` blocks feed `ratchet test --models`; `ratchet lint` is the static checker.

| Crate / file | Responsibility |
|---|---|
| `crates/ratchet-core/src/skill.rs` | Shared types: `SkillFile` (headings, sections, prose lines, blocks with positions), `Block`, `Entry`, `BlockRule`, `Scenario`, `RuleOrigin`, `Diagnostic`, `Code` |
| `crates/ratchet-syntax/src/skill.rs` | Block extraction, shorthand to `Rule`, scenarios, level edit inside a block |
| `crates/ratchet-io/src/{plan,skills}.rs` | File discovery (`skills::Ignore` reads `.ratchet/ignore`), the merged plan (`load_plan`, `load_session_plan`, `load_plan_at`, `set_rule_level`), the plan cache |
| `crates/ratchet-cli/src/lint/` | `ratchet lint`: E001 to E006, W101 to W113. `collect.rs` finds the files, `prose.rs` / `frontmatter.rs` / `contradictions.rs` / `rules.rs` / `skillcheck.rs` hold the checks, `facts.rs` answers questions about the repository (cached for the run), `baseline.rs` is `.ratchet/lint-baseline.json`, `fix.rs` is `--fix [--rules]`, `render.rs` prints text, JSON, SARIF and GitHub annotations |
| `ratchet-modeltest` | `ratchet test --models`: sandboxes, agent drivers, `.ratchet/models.yaml` registry, verdicts, report |
| `crates/ratchet-cli/tests/cli/model_test.rs` | Runner tests with the `cmd:` driver |

Mechanisms worth knowing:

- **One plan, two sources.** `plan_io::load_plan` returns the checks.yaml rules followed by the block rules; nothing downstream knows where a rule lives except `Loaded.origins`, which `promote` / `demote` use to edit the right file. A block rule is compiled to the same `Rule` as a checks.yaml rule and is written out and parsed back as checks.yaml before it is accepted.
- **No markdown on the hook path.** The hook reads rules from `<state_dir>/plan.cache.json` and stats its inputs. It writes the cache only when the state directory exists (`ratchet sync` creates it).
- **Strict in the CLI and CI, lenient in hooks.** A block that does not compile, or a duplicate id, stops `load_plan` / `load_plan_at` with `file:line:col: error[E00x]` lines; a hook skips that block and keeps the rest.
- **No-weaken needs no special case.** CI compares two plans, so a removed block, a deleted file and a lowered `level:` line are weakenings like their checks.yaml counterparts.
- **Observe mode.** `Overrides::force_level` in a sandbox's own state directory makes every rule `shadow` (the prose-only arm) or `enforce` (the enforced arm) for `ratchet test --models`. Only session hooks read it; CI never does.
- **Agents run in their own process group** with a small `sh` guardian per run, so a timeout or an interrupted runner leaves no agent behind (no `unsafe`, no extra dependency).

Example: `examples/orders-service` (inline ```` ```rule ```` and ```` ```scenario ```` blocks). `examples/ts-service` is the `.ratchet/checks.yaml` form.

## Not yet implemented (TODO)

AST rules, async shadow observers beyond the `async` flag, external linter config importers, a language server, pre-push hooks.
