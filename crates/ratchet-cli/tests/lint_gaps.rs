//! Integration tests for lint Gaps 3 & 4 through the `ratchet lint` binary:
//! - Gap 3: YAML frontmatter validation (`E006`) and zero-match globs (`W108`)
//! - Gap 4: Stale symbol references in referenced local source files (`W103`)
//!   and stale env-var references against `.env.example`/`.env.sample`/`.env.template` (`W103`)
//! - False-positive guards across every new check.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

struct Dir {
    path: PathBuf,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Dir {
    fn repo(name: &str) -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "ratchet-lint-gaps-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let dir = Dir { path };
        dir.git(&["init", "-q", "-b", "main"]);
        dir
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git").arg("-C").arg(&self.path).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn lint(&self, args: &[&str]) -> Out {
        lint_in(&self.path, args)
    }

    fn lint_json(&self, args: &[&str]) -> (i32, serde_json::Value) {
        let mut full = vec!["--json"];
        full.extend_from_slice(args);
        let out = self.lint(&full);
        let val: serde_json::Value = serde_json::from_str(&out.stdout)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}): stdout={:?} stderr={:?}", out.stdout, out.stderr));
        (out.code, val)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn lint_in(cwd: &Path, args: &[&str]) -> Out {
    let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
        .arg("lint")
        .args(args)
        .current_dir(cwd)
        .env("RATCHET_STATE_DIR", cwd.join("no-such-state"))
        .output()
        .unwrap();
    Out {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn diags_with_code<'a>(json: &'a serde_json::Value, code: &str) -> Vec<&'a serde_json::Value> {
    json["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"].as_str() == Some(code))
        .collect()
}

// ===========================================================================
// Gap 3: E006 — YAML frontmatter validation
// ===========================================================================

#[test]
fn e006_unclosed_and_malformed_frontmatter() {
    let dir = Dir::repo("e006-malformed");
    dir.write("src/app.ts", "export const ok = true;\n");
    dir.write(
        ".cursor/rules/unclosed.mdc",
        "---\ndescription: Billing rules\nglobs: src/**/*.ts\n\n# Body without closing delimiter\n",
    );
    dir.write(
        ".claude/rules/malformed.md",
        "---\nnot a key value line\npaths: \"unclosed quote\n---\n# Body\n",
    );
    dir.write(
        ".windsurf/rules/tabs-and-colon.md",
        "---\ndescription: use when: editing billing\nglobs:\n\t- src/**/*.ts\n---\n# Body\n",
    );
    dir.write(
        ".github/instructions/flow.instructions.md",
        "---\napplyTo: [\"src/**/*.ts\"\n---\n# Body\n",
    );

    let (code, json) = dir.lint_json(&[]);
    assert_eq!(code, 1, "E006 must exit 1: {json}");
    let e006 = diags_with_code(&json, "E006");
    assert!(e006.len() >= 5, "expected >= 5 E006 diagnostics, got: {e006:#?}");
    assert!(e006.iter().all(|d| d["severity"] == "error"));
    assert!(e006.iter().any(|d| d["file"] == ".cursor/rules/unclosed.mdc" && d["message"].as_str().unwrap().contains("unclosed")));
    assert!(e006.iter().any(|d| d["file"] == ".claude/rules/malformed.md" && d["message"].as_str().unwrap().contains("malformed")));
    assert!(e006.iter().any(|d| d["file"] == ".windsurf/rules/tabs-and-colon.md" && d["message"].as_str().unwrap().contains("tabs")));
    assert!(e006.iter().any(|d| d["file"] == ".windsurf/rules/tabs-and-colon.md" && d["message"].as_str().unwrap().contains("unquoted `:`")));
    assert!(e006.iter().any(|d| d["file"] == ".github/instructions/flow.instructions.md" && d["message"].as_str().unwrap().contains("flow")));
}

#[test]
fn e006_duplicate_keys_and_skill_md_required_fields() {
    let dir = Dir::repo("e006-dup-and-skill");
    dir.write("src/app.ts", "export const ok = true;\n");
    dir.write(
        ".cursor/rules/dup.mdc",
        "---\ndescription: First\nglobs: src/**/*.ts\ndescription: Second\n---\n# Body\n",
    );
    dir.write(
        ".claude/skills/missing-desc/SKILL.md",
        "---\nname: billing-helper\n---\n# Billing\n",
    );
    dir.write(
        ".claude/skills/missing-name/SKILL.md",
        "---\ndescription: Helps with billing\n---\n# Billing\n",
    );
    dir.write(
        ".claude/skills/empty-fields/SKILL.md",
        "---\nname: \"\"\ndescription:\n---\n# Empty\n",
    );

    let (code, json) = dir.lint_json(&[]);
    assert_eq!(code, 1, "{json}");
    let e006 = diags_with_code(&json, "E006");
    assert_eq!(e006.len(), 5, "expected 5 E006 diagnostics: {e006:#?}");

    assert!(e006.iter().any(|d| {
        d["file"] == ".cursor/rules/dup.mdc"
            && d["line"] == 4
            && d["message"].as_str().unwrap().contains("duplicate frontmatter key `description`")
    }));
    assert!(e006.iter().any(|d| {
        d["file"] == ".claude/skills/missing-desc/SKILL.md"
            && d["message"].as_str().unwrap().contains("missing required `description`")
    }));
    assert!(e006.iter().any(|d| {
        d["file"] == ".claude/skills/missing-name/SKILL.md"
            && d["message"].as_str().unwrap().contains("missing required `name`")
    }));
    assert_eq!(
        e006.iter().filter(|d| d["file"] == ".claude/skills/empty-fields/SKILL.md").count(),
        2
    );
}

#[test]
fn e006_false_positive_guards() {
    let dir = Dir::repo("e006-guards");
    dir.write("src/app.ts", "export const ok = true;\n");
    // Bare SKILL.md without frontmatter must NOT emit E006.
    dir.write(".claude/skills/bare/SKILL.md", "# Bare Skill\n\nUse clean helpers.\n");
    // Valid SKILL.md with block scalar description, nested metadata, and URL with `:`.
    dir.write(
        ".claude/skills/pdf-tools/SKILL.md",
        "---\nname: pdf-tools\ndescription: >-\n  Extract and merge PDF files safely.\nhomepage: https://example.com/docs\nmetadata:\n  author: acme\n  version: \"1.2\"\n---\n# PDF Tools\n",
    );
    // Non-SKILL.md files with frontmatter do NOT require `name` or `description`.
    dir.write(
        ".claude/rules/ts.md",
        "---\npaths:\n  - \"src/**/*.ts\"\n---\n# TS rules\n",
    );
    dir.write(
        ".cursor/rules/style.mdc",
        "---\ndescription: \"Rule: keep imports sorted\"\nglobs: src/**/*.ts\nalwaysApply: false\n---\n# Style\n",
    );
    dir.write(
        ".github/instructions/ts.instructions.md",
        "---\napplyTo: \"**/*.ts,**/*.tsx\"\n---\n# TS\n",
    );
    // Indent-0 YAML block sequence under a key is valid YAML 1.2.
    dir.write(
        ".claude/rules/indent0.md",
        "---\npaths:\n- src/**/*.ts\n---\n# Valid indent-0 list\n",
    );

    let (code, json) = dir.lint_json(&["--strict"]);
    assert_eq!(code, 0, "expected clean lint, got: {json}");
    assert!(diags_with_code(&json, "E006").is_empty(), "{json}");
    assert!(diags_with_code(&json, "W108").is_empty(), "{json}");
}

// ===========================================================================
// Gap 3: W108 — Zero-match frontmatter & rule scope globs
// ===========================================================================

#[test]
fn w108_dead_frontmatter_and_rule_scope_globs() {
    let dir = Dir::repo("w108-dead");
    dir.write("src/billing.ts", "export function createBillingClient() {}\n");

    dir.write(
        ".cursor/rules/legacy.mdc",
        "---\ndescription: Old payments\nglobs: src/legacy/**/*.ts\n---\n# Legacy\n",
    );
    dir.write(
        ".claude/rules/dead-paths.md",
        "---\npaths:\n  - \"packages/deleted/**\"\n---\n# Deleted\n",
    );
    dir.write(
        ".github/instructions/go.instructions.md",
        "---\napplyTo: \"backend/**/*.go\"\n---\n# Go rules\n",
    );
    dir.write(
        ".windsurf/rules/py.md",
        "---\ntrigger: glob\nglobs: [\"old/*.py\", \"deprecated/*.py\"]\n---\n# Python\n",
    );
    dir.write(
        "CLAUDE.md",
        "\
# Project

## no-skip-legacy
Do not skip legacy tests.

```rule
when: commit
pattern: \\.skip\\(
in: test/legacy/**
ok: test('a', () => {})
bad: test.skip('a', () => {})
```

## finish-old
Run checks after editing old files.

```rule
when: finish
require: pnpm test
after: old_src/**
ok: edit old_src/a.ts -> run pnpm test -> stop
bad: edit old_src/a.ts -> stop
```
",
    );

    let (code_default, json) = dir.lint_json(&[]);
    assert_eq!(code_default, 0, "W108 alone should exit 0 without --strict: {json}");
    let (code_strict, _) = dir.lint_json(&["--strict"]);
    assert_eq!(code_strict, 1, "W108 must exit 1 with --strict");

    let w108 = diags_with_code(&json, "W108");
    assert_eq!(w108.len(), 6, "expected 6 W108 diagnostics: {w108:#?}");
    assert!(w108.iter().all(|d| d["severity"] == "warning"));
    assert!(w108.iter().any(|d| d["file"] == ".cursor/rules/legacy.mdc" && d["message"].as_str().unwrap().contains("src/legacy/**/*.ts")));
    assert!(w108.iter().any(|d| d["file"] == ".claude/rules/dead-paths.md" && d["message"].as_str().unwrap().contains("packages/deleted/**")));
    assert!(w108.iter().any(|d| d["file"] == ".github/instructions/go.instructions.md" && d["message"].as_str().unwrap().contains("backend/**/*.go")));
    assert!(w108.iter().any(|d| d["file"] == ".windsurf/rules/py.md" && d["message"].as_str().unwrap().contains("old/*.py")));
    assert!(w108.iter().any(|d| d["file"] == "CLAUDE.md" && d["rule"] == "no-skip-legacy"));
    assert!(w108.iter().any(|d| d["file"] == "CLAUDE.md" && d["rule"] == "finish-old"));
}

#[test]
fn w108_empty_repo_and_valid_glob_false_positive_guards() {
    // 1. Empty repo (0 source files): generic `**/*.ts` and rule `after: src/**` stay quiet,
    //    while explicit non-existent directory prefix `src/legacy/**` in frontmatter IS flagged.
    let empty = Dir::repo("w108-empty");
    empty.write(
        ".claude/rules/generic.md",
        "---\npaths: [\"**/*.ts\"]\n---\n# TS\n",
    );
    empty.write(
        ".cursor/rules/explicit-dead.mdc",
        "---\ndescription: Dead dir\nglobs: src/legacy/**\n---\n# Dead\n",
    );
    empty.write(
        "CLAUDE.md",
        "## tests\n\n```rule\nwhen: finish\nrequire: pnpm test\nafter: src/**\nok: edit src/a.ts -> run pnpm test -> stop\nbad: edit src/a.ts -> stop\n```\n",
    );

    let (_, json) = empty.lint_json(&[]);
    let w108 = diags_with_code(&json, "W108");
    assert_eq!(w108.len(), 1, "only explicit non-existent dir prefix should fire in empty repo: {w108:#?}");
    assert_eq!(w108[0]["file"], ".cursor/rules/explicit-dead.mdc");

    // 2. Populated repo with valid globs (bare `*.ts`, brace expansion, multi-glob with one hit,
    //    negated exclusion, distributable skill under `skills/`).
    let populated = Dir::repo("w108-valid");
    populated.write("src/billing.ts", "export const x = 1;\n");
    populated.write(".cursor/rules/bare.mdc", "---\ndescription: Bare\nglobs: \"*.ts\"\n---\n# Bare\n");
    populated.write(".claude/rules/brace.md", "---\npaths: [\"src/**/*.{ts,tsx}\", \"!src/gen/**\"]\n---\n# Brace\n");
    populated.write(".github/instructions/multi.instructions.md", "---\napplyTo: \"src/**/*.ts,lib/**/*.js\"\n---\n# Multi\n");
    populated.write("skills/portable/SKILL.md", "---\nname: portable\ndescription: For other repos\nglobs: other_repo/**\n---\n# Portable\n");

    let (code, json) = populated.lint_json(&["--strict"]);
    assert_eq!(code, 0, "valid globs should produce 0 warnings: {json}");
    assert!(diags_with_code(&json, "W108").is_empty(), "{json}");
}

// ===========================================================================
// Gap 4a: W103 — Stale symbol in referenced local source file
// ===========================================================================

#[test]
fn w103_stale_symbols_in_local_source_files() {
    let dir = Dir::repo("w103-symbols");
    dir.write(
        "src/billing.ts",
        "\
export class BillingService {
  createInvoice() { return true; }
}
export function createBillingClient(apiKey: string) {
  return new BillingService();
}
",
    );
    dir.write(
        "src/auth.ts",
        "export function useSessionToken() { return 'tok'; }\n",
    );
    dir.write(
        "src/lib.rs",
        "pub fn parse_config() -> bool { true }\n",
    );
    dir.write(
        "CLAUDE.md",
        "\
# Architecture

- Call `createLegacyClient()` in `src/billing.ts` for checkout.
- Read auth state with `useAuthSession` from `src/auth.ts`.
- Load settings via `load_missing_config` in `src/lib.rs`.
- [billing](src/billing.ts) exports `MissingBillingType` for invoice models.
",
    );

    let (_, json) = dir.lint_json(&[]);
    let w103 = diags_with_code(&json, "W103");
    assert_eq!(w103.len(), 4, "expected 4 stale symbol W103 diagnostics: {w103:#?}");
    assert_eq!(json["summary"]["stale_references"], 4);
    assert!(w103.iter().any(|d| d["message"] == "symbol `createLegacyClient` not found in `src/billing.ts`"));
    assert!(w103.iter().any(|d| d["message"] == "symbol `useAuthSession` not found in `src/auth.ts`"));
    assert!(w103.iter().any(|d| d["message"] == "symbol `load_missing_config` not found in `src/lib.rs`"));
    assert!(w103.iter().any(|d| d["message"] == "symbol `MissingBillingType` not found in `src/billing.ts`"));
}

#[test]
fn w103_symbol_false_positive_guards() {
    let dir = Dir::repo("w103-symbol-guards");
    dir.write(
        "src/billing.ts",
        "\
export class BillingClient {
  chargeCard() { return true; }
}
export function createBillingClient() { return new BillingClient(); }
",
    );
    dir.write("docs/guide.md", "# Guide\n");
    dir.write("package.json", "{\"name\":\"demo\"}\n");
    dir.write(
        "CLAUDE.md",
        "\
# Guidelines

- Use `createBillingClient()` and `BillingClient` from `src/billing.ts`.
- Call `client.chargeCard()` in `src/billing.ts`.
- Never call `unsafeLegacyCharge()` in `src/billing.ts`.
- Avoid `deprecatedHelper` in `src/billing.ts`.
- `oldChargeFn()` in `src/billing.ts` was removed in v2.
- Check `src/billing.ts` for `GET`, `POST`, `HashMap`, `TypeScript`, `console.log()`, `main()`, `--strict`, `build`.
- See `docs/guide.md` for `someUnrelatedSymbol` and `package.json` for `otherSymbol`.
- See [billing](src/billing.ts) and `InvoiceModel` for invoice models.
- Loaded through `src/billing.ts` by `Bootstrap::ensure()`.
- [billing](src/billing.ts) is rendered inside `CheckoutLayout`; do not wire it by hand.
- The `rest_pre_dispatch` hook answers 401 for visitors. The exemption clears it on the public routes; `src/billing.ts` covers the paid ones.
",
    );

    let (_, json) = dir.lint_json(&[]);
    let w103 = diags_with_code(&json, "W103");
    assert!(w103.is_empty(), "expected 0 W103 false positives, got: {w103:#?}");
}

// ===========================================================================
// Gap 4b: W103 — Stale env-var references
// ===========================================================================

#[test]
fn w103_stale_env_vars_and_typo_hints() {
    let dir = Dir::repo("w103-env");
    dir.write(
        ".env.example",
        "\
STRIPE_SECRET_KEY=sk_test_xxx
DATABASE_URL=postgres://localhost/app
# OPTIONAL_SENTRY_DSN=https://example.com
",
    );
    dir.write(
        "CLAUDE.md",
        "\
# Config

- Set `STRIPE_WEBHOOK_KEY` in `.env` before running webhooks.
- Configure `STRIPE_SECRT_KEY` for API calls.
- Export `export BILLING_LEGACY_TOKEN=1` before running local jobs.
- Pass `$CUSTOM_MISSING_VAR` when starting the worker.
",
    );

    let (_, json) = dir.lint_json(&[]);
    let w103 = diags_with_code(&json, "W103");
    assert_eq!(w103.len(), 4, "expected 4 stale env-var W103 diagnostics: {w103:#?}");
    assert!(w103.iter().any(|d| d["message"] == "env var `STRIPE_WEBHOOK_KEY` is not declared in `.env.example`"));
    assert!(w103.iter().any(|d| {
        d["message"] == "env var `STRIPE_SECRT_KEY` is not declared in `.env.example`"
            && d["hint"] == "did you mean `STRIPE_SECRET_KEY`?"
    }));
    assert!(w103.iter().any(|d| d["message"] == "env var `BILLING_LEGACY_TOKEN` is not declared in `.env.example`"));
    assert!(w103.iter().any(|d| d["message"] == "env var `CUSTOM_MISSING_VAR` is not declared in `.env.example`"));

    // Also verify `.env.sample` and `.env.template` support.
    let sample = Dir::repo("w103-env-sample");
    sample.write(".env.sample", "ACME_API_KEY=demo\n");
    sample.write("CLAUDE.md", "# Env\n\nSet `ACME_OLD_KEY` in your env file.\n");
    let (_, sjson) = sample.lint_json(&[]);
    let sw103 = diags_with_code(&sjson, "W103");
    assert_eq!(sw103.len(), 1, "{sw103:#?}");
    assert_eq!(sw103[0]["message"], "env var `ACME_OLD_KEY` is not declared in `.env.sample`");

    let template = Dir::repo("w103-env-template");
    template.write(".env.template", "ACME_API_KEY=demo\n");
    template.write("CLAUDE.md", "# Env\n\nConfigure `ACME_LEGACY_URL` variable.\n");
    let (_, tjson) = template.lint_json(&[]);
    let tw103 = diags_with_code(&tjson, "W103");
    assert_eq!(tw103.len(), 1, "{tw103:#?}");
    assert_eq!(tw103[0]["message"], "env var `ACME_LEGACY_URL` is not declared in `.env.template`");
}

#[test]
fn w103_env_var_false_positive_guards() {
    // 1. Repo WITH `.env.example`: valid vars, commented optional vars, standard vars,
    //    and non-env ALL_CAPS constants without env context must NOT trigger W103.
    let dir = Dir::repo("w103-env-guards");
    dir.write(
        ".env.example",
        "STRIPE_SECRET_KEY=sk_test_123\n# OPTIONAL_SENTRY_DSN=https://sentry.io\n",
    );
    dir.write(
        "CLAUDE.md",
        "\
# Config

- Set `STRIPE_SECRET_KEY` and `OPTIONAL_SENTRY_DSN` in `.env`.
- Standard env vars: `PATH`, `HOME`, `CI`, `NODE_ENV`, `RUST_LOG`, `GITHUB_ACTIONS`, `RATCHET_STATE_DIR`, `RATCHET_BIN`, `RATCHET_VERSION`.
- Return `NOT_FOUND`, `INTERNAL_SERVER_ERROR`, or `CUSTOM_STATUS_CODE` on errors.
- Example env var: e.g. `FAKE_WEBHOOK_KEY` or `YOUR_API_KEY` in `.env`.
",
    );
    let (_, json) = dir.lint_json(&[]);
    assert!(diags_with_code(&json, "W103").is_empty(), "{json}");

    // 2. Repo WITHOUT any `.env.example`/`.env.sample`/`.env.template`: env vars stay quiet.
    let no_env = Dir::repo("w103-no-env-template");
    no_env.write("CLAUDE.md", "# Config\n\nSet `STRIPE_WEBHOOK_KEY` in `.env`.\n");
    let (_, json2) = no_env.lint_json(&[]);
    assert!(diags_with_code(&json2, "W103").is_empty(), "{json2}");
}
