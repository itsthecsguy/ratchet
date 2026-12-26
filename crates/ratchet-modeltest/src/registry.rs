//! Extensible model & driver registry (`models.yaml`).
//!
//! Layered configuration (highest precedence first):
//! 1. `<repo>/.ratchet/models.yaml`
//! 2. `$XDG_CONFIG_HOME/ratchet/models.yaml` (or `~/.config/ratchet/models.yaml`)
//! 3. Built-in aliases and harnesses
//!
//! Example `models.yaml`:
//! ```yaml
//! aliases:
//!   my-gpt: codex:gpt-5.4@high
//!   local-qwen: ollama-agent:qwen3-coder
//! drivers:
//!   ollama-agent:
//!     program: my-agent
//!     args: ["--model", "{model}", "--prompt", "{task}"]
//!     args_no_model: ["--prompt", "{task}"]
//!     hook_target: none
//!     stream_format: jsonl
//!     env:
//!       OLLAMA_HOST: "http://localhost:11434"
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::driver;
use crate::spec::{ModelSpec, ALIASES, BUILTIN_HARNESSES};

/// Repo-relative path to the model registry config file.
pub const MODELS_FILE: &str = ".ratchet/models.yaml";

/// Accepted `hook_target` values in `models.yaml` (in addition to `none`).
pub const VALID_HOOK_TARGETS: [&str; 9] = [
    "claude",
    "antigravity",
    "codex",
    "cursor",
    "gemini",
    "amp",
    "copilot",
    "opencode",
    "windsurf",
];

/// Output stream format parsed by `driver::parse_stream`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamFormat {
    Claude,
    #[serde(alias = "antigravity")]
    Agy,
    Codex,
    Gemini,
    Amp,
    Cursor,
    Copilot,
    OpenCode,
    #[serde(alias = "jsonl")]
    #[default]
    Generic,
}

/// Custom CLI driver defined under `drivers:` in `models.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomDriverConfig {
    /// Executable name (looked up on `PATH`) or path.
    pub program: String,
    /// Arguments template used when a model is specified (or always if
    /// `args_no_model` is omitted). Supports `{task}`, `{model}`, `{effort}`,
    /// and `{sandbox}`.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional arguments template used when the driver is invoked bare
    /// (without a model id).
    #[serde(default)]
    pub args_no_model: Option<Vec<String>>,
    /// Hook target harness (`none` or one of `VALID_HOOK_TARGETS`).
    #[serde(default)]
    pub hook_target: Option<String>,
    /// Output stream parser format (defaults to `generic` / `jsonl`).
    #[serde(default)]
    pub stream_format: StreamFormat,
    /// Extra environment variables applied to the child process.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl CustomDriverConfig {
    /// Canonical harness name for hook installation, or `None` when hookless.
    pub fn preferred_harness(&self) -> Option<&'static str> {
        let raw = self.hook_target.as_deref()?;
        normalize_hook_target(raw).ok().flatten()
    }
}

/// Normalizes a `hook_target` string to a canonical harness identifier.
pub fn normalize_hook_target(raw: &str) -> Result<Option<&'static str>> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "" | "none" => Ok(None),
        "claude" => Ok(Some("claude")),
        "antigravity" | "agy" => Ok(Some("antigravity")),
        "codex" => Ok(Some("codex")),
        "cursor" => Ok(Some("cursor")),
        "gemini" => Ok(Some("gemini")),
        "amp" => Ok(Some("amp")),
        "copilot" => Ok(Some("copilot")),
        "opencode" => Ok(Some("opencode")),
        "windsurf" => Ok(Some("windsurf")),
        _ => bail!(
            "unknown hook_target `{raw}`; expected `none` or one of {}",
            VALID_HOOK_TARGETS.join(", ")
        ),
    }
}

/// On-disk schema of `models.yaml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelsFile {
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    #[serde(default)]
    pub drivers: BTreeMap<String, CustomDriverConfig>,
}

/// Merged view of built-in aliases/harnesses plus user and repo `models.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelRegistry {
    /// Effective alias map (alias -> target spec).
    pub aliases: BTreeMap<String, String>,
    /// Custom drivers keyed by driver name.
    pub drivers: BTreeMap<String, CustomDriverConfig>,
    /// Aliases defined or overridden by config files (user or repo).
    pub custom_aliases: BTreeSet<String>,
    /// Config files loaded, from lowest to highest precedence.
    pub loaded_files: Vec<PathBuf>,
}

impl Default for ModelRegistry {
    fn default() -> Self {
        Self::builtins()
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    match std::env::var_os(name) {
        Some(v) if !v.is_empty() => Some(PathBuf::from(v)),
        _ => None,
    }
}

/// `$XDG_CONFIG_HOME/ratchet/models.yaml` (when `XDG_CONFIG_HOME` is absolute),
/// else `<home>/.config/ratchet/models.yaml` (`$HOME`, `%USERPROFILE%`, or `%HOMEDRIVE%%HOMEPATH%`).
pub fn user_models_path() -> Option<PathBuf> {
    if let Some(dir) = env_path("XDG_CONFIG_HOME").filter(|d| d.is_absolute()) {
        return Some(dir.join("ratchet").join("models.yaml"));
    }
    let home = ratchet_io::paths::home_dir()?;
    Some(home.join(".config").join("ratchet").join("models.yaml"))
}

/// `<root>/.ratchet/models.yaml`.
pub fn repo_models_path(root: &Path) -> PathBuf {
    root.join(MODELS_FILE)
}

fn validate_driver_name(name: &str, source: &str) -> Result<()> {
    if name.is_empty()
        || name.contains(':')
        || name.contains('@')
        || name.chars().any(char::is_whitespace)
    {
        bail!("{source}: invalid driver name `{name}` (must be non-empty without `:`, `@`, or whitespace)");
    }
    if name == "cmd" {
        bail!("{source}: driver name `cmd` is reserved");
    }
    Ok(())
}

fn validate_alias_name(name: &str, source: &str) -> Result<()> {
    if name.is_empty()
        || name.contains(':')
        || name.contains('@')
        || name.chars().any(char::is_whitespace)
    {
        bail!("{source}: invalid alias name `{name}` (must be non-empty without `:`, `@`, or whitespace)");
    }
    Ok(())
}

impl ModelRegistry {
    /// Built-in aliases and harnesses only (no disk I/O).
    pub fn builtins() -> Self {
        let aliases = ALIASES
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Self {
            aliases,
            drivers: BTreeMap::new(),
            custom_aliases: BTreeSet::new(),
            loaded_files: Vec::new(),
        }
    }

    /// Loads built-ins, overlaid with user config (`~/.config/ratchet/models.yaml`
    /// / `$XDG_CONFIG_HOME/ratchet/models.yaml`) and repo config
    /// (`<root>/.ratchet/models.yaml`) when present.
    pub fn load(root: Option<&Path>) -> Result<Self> {
        let user_path = user_models_path();
        let repo_path = root.map(repo_models_path);
        Self::load_from_paths(user_path.as_deref(), repo_path.as_deref())
    }

    /// Loads built-ins overlaid with explicit optional user and repo config paths.
    pub fn load_from_paths(user_path: Option<&Path>, repo_path: Option<&Path>) -> Result<Self> {
        let mut reg = Self::builtins();
        for path in [user_path, repo_path].into_iter().flatten() {
            if !path.is_file() {
                continue;
            }
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            reg.apply_yaml(&text, &path.display().to_string())?;
            reg.loaded_files.push(path.to_path_buf());
        }
        Ok(reg)
    }

    /// Parses one YAML document and merges its `aliases` and `drivers` on top
    /// of this registry. A driver takes the place of an alias of the same
    /// name, unless this document has both: then the alias is read first.
    pub fn apply_yaml(&mut self, yaml: &str, source: &str) -> Result<()> {
        if yaml.trim().is_empty() {
            return Ok(());
        }
        let parsed: ModelsFile = serde_yaml_ng::from_str(yaml)
            .with_context(|| format!("parsing model registry YAML in {source}"))?;
        let aliases_here: BTreeSet<String> = parsed.aliases.keys().cloned().collect();
        for (name, target) in parsed.aliases {
            validate_alias_name(&name, source)?;
            let target = target.trim().to_owned();
            if target.is_empty() {
                bail!("{source}: alias `{name}` maps to an empty spec");
            }
            self.aliases.insert(name.clone(), target);
            self.custom_aliases.insert(name);
        }
        for (name, cfg) in parsed.drivers {
            validate_driver_name(&name, source)?;
            // The alias was made in a layer below this file.
            if !aliases_here.contains(&name) {
                self.aliases.remove(&name);
                self.custom_aliases.remove(&name);
            }
            if cfg.program.trim().is_empty() {
                bail!("{source}: driver `{name}` has an empty `program`");
            }
            if let Some(ht) = &cfg.hook_target {
                if let Err(e) = normalize_hook_target(ht) {
                    bail!("{source}: driver `{name}`: {e}");
                }
            }
            self.drivers.insert(name, cfg);
        }
        Ok(())
    }

    /// Looks up an alias by name.
    pub fn resolve_alias(&self, name: &str) -> Option<&str> {
        self.aliases.get(name).map(String::as_str)
    }

    /// Looks up a custom driver by name.
    pub fn driver(&self, name: &str) -> Option<&CustomDriverConfig> {
        self.drivers.get(name)
    }

    /// True if `name` is a built-in harness or a configured custom driver.
    pub fn is_known_harness(&self, name: &str) -> bool {
        BUILTIN_HARNESSES.contains(&name) || self.drivers.contains_key(name)
    }
}

/// Kind of an entry returned by `list_available_models`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CatalogKind {
    /// Built-in short alias (e.g. `opus`, `sonnet`, `gpt5`, `amp-rush`).
    Alias,
    /// User- or repo-defined alias from `models.yaml`.
    CustomAlias,
    /// Built-in harness usable bare or as `<harness>:<model>`.
    Harness,
    /// Custom driver from `models.yaml`.
    CustomDriver,
}

/// One available model, alias, or harness driver for `ratchet test --list-models`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCatalogEntry {
    /// Name usable directly in `--models` (or as `<name>:<model>` for harnesses/drivers).
    pub name: String,
    pub kind: CatalogKind,
    /// Target spec (for aliases) or `<harness>[:<model>]` form (for harnesses/drivers).
    pub target: String,
    /// Harness or custom driver name (e.g. `claude`, `codex`, `ollama-agent`).
    pub harness: String,
    /// CLI executable name checked on `PATH` (or path for `cmd:` / path-based custom drivers).
    pub cli: String,
    /// Whether the harness CLI binary is currently available on `PATH` (or on disk).
    pub available: bool,
    /// Resolved path to the CLI binary when `available` is true.
    pub cli_path: Option<PathBuf>,
    /// Hook target harness name (`claude`, `codex`, etc.), or `None` when hookless.
    pub hook_target: Option<String>,
}

fn builtin_harness_cli(harness: &str) -> (&'static str, Option<PathBuf>) {
    match harness {
        "claude" => ("claude", driver::find_on_path("claude")),
        "agy" => ("agy", driver::find_on_path("agy")),
        "codex" => ("codex", driver::find_on_path("codex")),
        "cursor" => {
            if let Some(p) = driver::find_on_path("cursor-agent") {
                ("cursor-agent", Some(p))
            } else if let Some(p) = driver::find_on_path("agent") {
                ("agent", Some(p))
            } else {
                ("cursor-agent", None)
            }
        }
        "amp" => ("amp", driver::find_on_path("amp")),
        "gemini" => ("gemini", driver::find_on_path("gemini")),
        "copilot" => ("copilot", driver::find_on_path("copilot")),
        "opencode" => ("opencode", driver::find_on_path("opencode")),
        _ => ("", None),
    }
}

fn builtin_harness_hook_target(harness: &str) -> Option<&'static str> {
    match harness {
        "claude" => Some("claude"),
        "agy" => Some("antigravity"),
        "codex" => Some("codex"),
        "cursor" => Some("cursor"),
        "amp" => Some("amp"),
        "gemini" => Some("gemini"),
        "copilot" => Some("copilot"),
        "opencode" => Some("opencode"),
        _ => None,
    }
}

fn find_program(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    if program.contains('/') || program.contains(std::path::MAIN_SEPARATOR) {
        p.is_file().then(|| p.to_path_buf())
    } else {
        driver::find_on_path(program)
    }
}

fn resolve_cli_for_harness(harness: &str, registry: &ModelRegistry) -> (String, Option<PathBuf>, Option<String>) {
    if let Some(cfg) = registry.driver(harness) {
        let path = find_program(&cfg.program);
        let hook = cfg.preferred_harness().map(str::to_owned);
        return (cfg.program.clone(), path, hook);
    }
    let (cli, path) = builtin_harness_cli(harness);
    let hook = builtin_harness_hook_target(harness).map(str::to_owned);
    (cli.to_owned(), path, hook)
}

/// Reports built-in and custom harnesses, drivers, and aliases along with
/// whether each harness CLI binary is currently available on `PATH`.
pub fn list_available_models(root: Option<&Path>) -> Vec<ModelCatalogEntry> {
    let registry = ModelRegistry::load(root).unwrap_or_else(|_| ModelRegistry::builtins());
    list_available_models_with_registry(&registry)
}

/// Pure-with-PATH variant of `list_available_models` taking an already-loaded
/// `ModelRegistry`.
pub fn list_available_models_with_registry(registry: &ModelRegistry) -> Vec<ModelCatalogEntry> {
    let mut entries = Vec::new();

    // 1. Built-in harnesses, but those a driver of the same name replaces.
    for harness in BUILTIN_HARNESSES.into_iter().filter(|h| registry.driver(h).is_none()) {
        let (cli, cli_path, hook_target) = resolve_cli_for_harness(harness, registry);
        entries.push(ModelCatalogEntry {
            name: harness.to_owned(),
            kind: CatalogKind::Harness,
            target: format!("{harness}[:<model>]"),
            harness: harness.to_owned(),
            cli,
            available: cli_path.is_some(),
            cli_path,
            hook_target,
        });
    }

    // 2. Custom drivers from models.yaml.
    for (name, cfg) in &registry.drivers {
        let cli_path = find_program(&cfg.program);
        entries.push(ModelCatalogEntry {
            name: name.clone(),
            kind: CatalogKind::CustomDriver,
            target: format!("{name}[:<model>]"),
            harness: name.clone(),
            cli: cfg.program.clone(),
            available: cli_path.is_some(),
            cli_path,
            hook_target: cfg.preferred_harness().map(str::to_owned),
        });
    }

    // 3. Built-in aliases (skipping identity bare-harness aliases unless overridden)
    //    and custom aliases from models.yaml.
    for (alias, target) in &registry.aliases {
        let is_custom = registry.custom_aliases.contains(alias);
        if !is_custom && target == alias && BUILTIN_HARNESSES.contains(&alias.as_str()) {
            continue;
        }
        let parsed = ModelSpec::parse_with_registry(alias, registry).ok();
        let harness = parsed
            .as_ref()
            .map(|s| s.agent.harness().to_owned())
            .unwrap_or_else(|| target.split(':').next().unwrap_or(target).to_owned());
        let (cli, cli_path, hook_target) = if let Some(spec) = &parsed {
            match &spec.agent {
                crate::spec::Agent::Cmd { executable } => {
                    let path = executable.is_file().then(|| executable.clone());
                    (executable.to_string_lossy().into_owned(), path, None)
                }
                _ => resolve_cli_for_harness(&harness, registry),
            }
        } else {
            resolve_cli_for_harness(&harness, registry)
        };
        entries.push(ModelCatalogEntry {
            name: alias.clone(),
            kind: if is_custom { CatalogKind::CustomAlias } else { CatalogKind::Alias },
            target: target.clone(),
            harness,
            cli,
            available: cli_path.is_some(),
            cli_path,
            hook_target,
        });
    }

    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ratchet-mt-reg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn layered_yaml_precedence_repo_over_user_over_builtin() {
        let dir = temp_dir("layers");
        let user_yaml = dir.join("user-models.yaml");
        let repo_yaml = dir.join("repo-models.yaml");

        std::fs::write(
            &user_yaml,
            r#"
aliases:
  my-gpt: codex:gpt-5.3@medium
  sonnet: claude:claude-sonnet-user
drivers:
  ollama-agent:
    program: user-agent
    args: ["--model", "{model}", "--prompt", "{task}"]
    args_no_model: ["--prompt", "{task}"]
    hook_target: none
    stream_format: jsonl
    env:
      OLLAMA_HOST: "http://localhost:11434"
"#,
        )
        .unwrap();

        std::fs::write(
            &repo_yaml,
            r#"
aliases:
  my-gpt: codex:gpt-5.4@high
  local-qwen: ollama-agent:qwen3-coder
drivers:
  ollama-agent:
    program: repo-agent
    args: ["-m", "{model}", "{task}"]
    hook_target: codex
    stream_format: codex
"#,
        )
        .unwrap();

        let reg = ModelRegistry::load_from_paths(Some(&user_yaml), Some(&repo_yaml)).unwrap();
        assert_eq!(reg.loaded_files, vec![user_yaml.clone(), repo_yaml.clone()]);
        // Repo overrides user
        assert_eq!(reg.resolve_alias("my-gpt"), Some("codex:gpt-5.4@high"));
        // User overrides built-in
        assert_eq!(reg.resolve_alias("sonnet"), Some("claude:claude-sonnet-user"));
        // Built-in still present
        assert_eq!(reg.resolve_alias("opus"), Some("claude:claude-opus-5-5@medium"));
        // Repo-only alias present
        assert_eq!(reg.resolve_alias("local-qwen"), Some("ollama-agent:qwen3-coder"));
        // Repo overrides user driver
        let drv = reg.driver("ollama-agent").unwrap();
        assert_eq!(drv.program, "repo-agent");
        assert_eq!(drv.preferred_harness(), Some("codex"));
        assert_eq!(drv.stream_format, StreamFormat::Codex);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn yaml_schema_supports_all_fields_and_rejects_bad_values() {
        let mut reg = ModelRegistry::builtins();
        reg.apply_yaml(
            r#"
aliases:
  local-qwen: ollama-agent:qwen3-coder
drivers:
  ollama-agent:
    program: my-agent
    args: ["--model", "{model}", "--prompt", "{task}"]
    args_no_model: ["--prompt", "{task}"]
    hook_target: none
    stream_format: jsonl
    env:
      OLLAMA_HOST: "http://localhost:11434"
"#,
            "test.yaml",
        )
        .unwrap();
        let drv = reg.driver("ollama-agent").unwrap();
        assert_eq!(drv.program, "my-agent");
        assert_eq!(drv.args, vec!["--model", "{model}", "--prompt", "{task}"]);
        assert_eq!(drv.args_no_model.as_deref(), Some(&["--prompt".to_owned(), "{task}".to_owned()][..]));
        assert_eq!(drv.preferred_harness(), None);
        assert_eq!(drv.stream_format, StreamFormat::Generic);
        assert_eq!(drv.env.get("OLLAMA_HOST").map(String::as_str), Some("http://localhost:11434"));

        // Invalid hook_target is rejected.
        let mut bad = ModelRegistry::builtins();
        let err = bad
            .apply_yaml(
                "drivers:\n  x:\n    program: foo\n    hook_target: unknown-ide\n",
                "bad.yaml",
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown-ide") || err.contains("hook_target"), "{err}");

        // Reserved driver name `cmd` is rejected.
        let mut bad2 = ModelRegistry::builtins();
        assert!(bad2
            .apply_yaml("drivers:\n  cmd:\n    program: foo\n", "bad2.yaml")
            .is_err());

        // Unknown top-level field is rejected.
        let mut bad3 = ModelRegistry::builtins();
        assert!(bad3.apply_yaml("drivres: {}\n", "bad3.yaml").is_err());
    }

    #[test]
    fn a_driver_comes_before_an_alias_of_a_lower_layer() {
        let driver = |name: &str| format!("drivers:\n  {name}: {{ program: mine, args: ['{{task}}'] }}\n");
        let harness = |reg: &ModelRegistry, spec: &str| {
            let spec = ModelSpec::parse_with_registry(spec, reg).unwrap();
            (spec.agent.harness().to_owned(), spec.agent.model().map(str::to_owned))
        };

        // Over a built-in alias, and over one of the user's file.
        let mut reg = ModelRegistry::builtins();
        reg.apply_yaml("aliases:\n  quick: codex:gpt-5.4\n", "user").unwrap();
        assert_eq!(harness(&reg, "quick").0, "codex");
        reg.apply_yaml(&driver("flash"), "repo").unwrap();
        reg.apply_yaml(&driver("quick"), "repo").unwrap();
        assert_eq!(harness(&reg, "flash"), ("flash".to_owned(), None));
        assert_eq!(harness(&reg, "quick"), ("quick".to_owned(), None));
        assert_eq!(harness(&reg, "opus").0, "claude");
        let rows = list_available_models_with_registry(&reg);
        assert_eq!(rows.iter().filter(|e| e.name == "flash" || e.name == "quick").count(), 2);

        // An alias written next to the driver, or above it, still names it.
        let both = format!("aliases:\n  flash: flash:small\n{}", driver("flash"));
        let mut reg = ModelRegistry::builtins();
        reg.apply_yaml(&both, "repo").unwrap();
        assert_eq!(harness(&reg, "flash"), ("flash".to_owned(), Some("small".to_owned())));
        let mut reg = ModelRegistry::builtins();
        reg.apply_yaml(&driver("flash"), "user").unwrap();
        reg.apply_yaml("aliases:\n  flash: codex:gpt-5.4\n", "repo").unwrap();
        assert_eq!(harness(&reg, "flash").0, "codex");
    }

    #[test]
    fn a_driver_that_replaces_a_harness_is_listed_once() {
        let mut reg = ModelRegistry::builtins();
        reg.apply_yaml("drivers:\n  codex: { program: my-codex, args: ['{task}'] }\n", "repo").unwrap();
        let rows: Vec<_> = list_available_models_with_registry(&reg).into_iter().filter(|e| e.name == "codex").collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!((rows[0].kind, rows[0].cli.as_str()), (CatalogKind::CustomDriver, "my-codex"));
    }

    #[test]
    fn catalog_lists_builtins_and_custom_entries() {
        let mut reg = ModelRegistry::builtins();
        reg.apply_yaml(
            r#"
aliases:
  my-gpt: codex:gpt-5.4@high
  local-qwen: ollama-agent:qwen3-coder
drivers:
  ollama-agent:
    program: /definitely/missing/my-agent
    args: ["{task}"]
    hook_target: none
"#,
            "test.yaml",
        )
        .unwrap();

        let entries = list_available_models_with_registry(&reg);
        let names: BTreeSet<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        for required in [
            "claude",
            "agy",
            "codex",
            "cursor",
            "amp",
            "gemini",
            "copilot",
            "opencode",
            "opus",
            "sonnet",
            "haiku",
            "neon",
            "flash",
            "pro",
            "gpt5",
            "amp-rush",
            "ollama-agent",
            "my-gpt",
            "local-qwen",
        ] {
            assert!(names.contains(required), "missing `{required}` in catalog: {names:?}");
        }
        let custom_drv = entries.iter().find(|e| e.name == "ollama-agent").unwrap();
        assert_eq!(custom_drv.kind, CatalogKind::CustomDriver);
        assert!(!custom_drv.available);
        assert_eq!(custom_drv.hook_target, None);

        let custom_alias = entries.iter().find(|e| e.name == "my-gpt").unwrap();
        assert_eq!(custom_alias.kind, CatalogKind::CustomAlias);
        assert_eq!(custom_alias.harness, "codex");
        assert_eq!(custom_alias.hook_target.as_deref(), Some("codex"));
    }
}
