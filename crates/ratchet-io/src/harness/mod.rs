//! Unified 9-harness adapter registry (`HarnessId`, `HarnessCapabilities`,
//! `HarnessAdapter`) and shared JSON hook-file engine (`json_store`).
//!
//! Dispatches hook sync, sandbox sync, removal, stamp/binary inspection, and
//! repository marker detection uniformly across all 9 supported coding agent
//! harnesses without duplicating per-harness match ladders in downstream
//! crates (`ratchet-cli`, `ratchet-hook`, `ratchet-modeltest`).

pub mod json_store;

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use ratchet_core::types::Plan;
use serde::{Deserialize, Serialize};

use crate::settings::SyncReport;
use crate::{amp, antigravity, codex, copilot, cursor, gemini, opencode, paths, settings, windsurf};

use json_store::file_has_shared_hooks;

/// Every coding-agent harness supported by Ratchet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HarnessId {
    Claude,
    Antigravity,
    Codex,
    Cursor,
    Gemini,
    Amp,
    Copilot,
    OpenCode,
    Windsurf,
}

/// Lifecycle hook capabilities supported natively by a harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HarnessCapabilities {
    /// Can intercept and block/warn before a tool executes.
    pub pre_tool_use: bool,
    /// Can observe tool completion for freshness evidence.
    pub post_tool_use: bool,
    /// Can synchronously block/continue at agent stop/finish.
    pub stop_block: bool,
    /// Supports a synchronous session-start hook.
    pub session_start: bool,
}

impl HarnessId {
    /// All 9 supported harnesses in canonical order.
    pub const ALL: [HarnessId; 9] = [
        HarnessId::Claude,
        HarnessId::Antigravity,
        HarnessId::Codex,
        HarnessId::Cursor,
        HarnessId::Gemini,
        HarnessId::Amp,
        HarnessId::Copilot,
        HarnessId::OpenCode,
        HarnessId::Windsurf,
    ];

    /// Canonical lowercase CLI identifier (`--harness <id>`).
    pub const fn as_str(self) -> &'static str {
        match self {
            HarnessId::Claude => "claude",
            HarnessId::Antigravity => "antigravity",
            HarnessId::Codex => "codex",
            HarnessId::Cursor => "cursor",
            HarnessId::Gemini => "gemini",
            HarnessId::Amp => "amp",
            HarnessId::Copilot => "copilot",
            HarnessId::OpenCode => "opencode",
            HarnessId::Windsurf => "windsurf",
        }
    }

    /// Human-readable display name for CLI output.
    pub const fn display_name(self) -> &'static str {
        match self {
            HarnessId::Claude => "Claude Code",
            HarnessId::Antigravity => "Antigravity",
            HarnessId::Codex => "Codex CLI",
            HarnessId::Cursor => "Cursor",
            HarnessId::Gemini => "Gemini CLI",
            HarnessId::Amp => "Amp",
            HarnessId::Copilot => "GitHub Copilot CLI",
            HarnessId::OpenCode => "OpenCode",
            HarnessId::Windsurf => "Windsurf",
        }
    }

    /// Parses a harness name or common alias (case-insensitive).
    pub fn parse(s: &str) -> Option<HarnessId> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claudecode" => Some(HarnessId::Claude),
            "antigravity" | "agy" | "anti-gravity" => Some(HarnessId::Antigravity),
            "codex" | "codex-cli" | "openai-codex" => Some(HarnessId::Codex),
            "cursor" | "cursor-agent" | "cursor-cli" => Some(HarnessId::Cursor),
            "gemini" | "gemini-cli" => Some(HarnessId::Gemini),
            "amp" | "ampcode" | "amp-cli" => Some(HarnessId::Amp),
            "copilot" | "github-copilot" | "copilot-cli" | "gh-copilot" => Some(HarnessId::Copilot),
            "opencode" | "open-code" => Some(HarnessId::OpenCode),
            "windsurf" | "cascade" | "codeium" => Some(HarnessId::Windsurf),
            _ => None,
        }
    }

    /// Parses `"all"` or a comma-separated list of harness names/aliases into
    /// a deduplicated list preserving input order.
    pub fn parse_list(s: &str) -> Result<Vec<HarnessId>> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            bail!(
                "empty harness list; expected `all` or a comma-separated list of: {}",
                Self::ALL.iter().map(|h| h.as_str()).collect::<Vec<_>>().join(", ")
            );
        }
        let mut out = Vec::new();
        for part in trimmed.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("all") {
                for id in Self::ALL {
                    if !out.contains(&id) {
                        out.push(id);
                    }
                }
                continue;
            }
            let Some(id) = Self::parse(token) else {
                bail!(
                    "unknown harness `{token}`; expected `all` or one of: {}",
                    Self::ALL.iter().map(|h| h.as_str()).collect::<Vec<_>>().join(", ")
                );
            };
            if !out.contains(&id) {
                out.push(id);
            }
        }
        if out.is_empty() {
            bail!(
                "empty harness list; expected `all` or a comma-separated list of: {}",
                Self::ALL.iter().map(|h| h.as_str()).collect::<Vec<_>>().join(", ")
            );
        }
        Ok(out)
    }

    /// Repo-relative path to this harness's hooks config or plugin file.
    pub fn hooks_rel_path(self) -> &'static str {
        adapter(self).hooks_rel_path()
    }

    /// Repo-relative file/directory markers indicating this harness is used in a repo.
    pub fn repo_markers(self) -> &'static [&'static str] {
        adapter(self).repo_markers()
    }

    /// Executable names checked on `PATH` for this harness.
    pub fn path_binaries(self) -> &'static [&'static str] {
        adapter(self).path_binaries()
    }

    /// Lifecycle hook capabilities of this harness.
    pub fn capabilities(self) -> HarnessCapabilities {
        adapter(self).capabilities()
    }

    /// Which of `repo_markers()` are present in `root`.
    pub fn detect_in_repo(self, root: &Path) -> Vec<&'static str> {
        adapter(self).detect_in_repo(root)
    }

    /// Syncs hooks for `plan` into `root` using an explicit `state_dir`.
    pub fn sync_in(self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        adapter(self).sync_in(root, plan, bin, state_dir)
    }

    /// Syncs hooks for a model-test sandbox, guaranteeing a synchronous
    /// `SessionStart` hook whenever the harness supports `session_start`.
    pub fn sync_for_sandbox(self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        adapter(self).sync_for_sandbox(root, plan, bin, state_dir)
    }

    /// Removes Ratchet's hooks for this harness from `root` using `state_dir`.
    pub fn remove_in(self, root: &Path, state_dir: &Path) -> Result<bool> {
        adapter(self).remove_in(root, state_dir)
    }

    /// Installed hook stamp in `root`, if present.
    pub fn stamp(self, root: &Path) -> Result<Option<String>> {
        adapter(self).stamp(root)
    }

    /// Binary paths referenced by installed Ratchet hooks in `root`.
    pub fn installed_binaries(self, root: &Path) -> Vec<String> {
        adapter(self).installed_binaries(root)
    }

    /// True when Ratchet created the hooks file in `root`.
    pub fn created_by_ratchet(self, root: &Path) -> bool {
        adapter(self).created_by_ratchet(root)
    }

    /// Optional informational note shown after syncing this harness.
    pub fn post_sync_note(self) -> Option<&'static str> {
        adapter(self).post_sync_note()
    }

    /// Repo-relative path to the team-shared hooks file, if `--shared` is supported.
    pub fn shared_hooks_rel_path(self) -> Option<&'static str> {
        adapter(self).shared_hooks_rel_path()
    }

    /// Syncs team-shared hooks (with graceful missing-binary fallback) into `root`.
    /// Returns `Ok(None)` when this harness does not support `--shared`.
    pub fn sync_shared(self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        adapter(self).sync_shared(root, plan)
    }

    /// True when committed `--shared` Ratchet hooks are currently active for this harness.
    pub fn has_shared_hooks(self, root: &Path) -> bool {
        adapter(self).has_shared_hooks(root)
    }

    /// Re-syncs hooks while preserving committed `--shared` mode when active;
    /// otherwise re-syncs local hooks via [`Self::sync_in`].
    pub fn resync_preserving_mode(
        self,
        root: &Path,
        plan: &Plan,
        bin: &Path,
        state_dir: &Path,
    ) -> Result<Option<SyncReport>> {
        adapter(self).resync_preserving_mode(root, plan, bin, state_dir)
    }
}

impl fmt::Display for HarnessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Uniform adapter interface implemented for all 9 harnesses.
pub trait HarnessAdapter: Sync {
    fn id(&self) -> HarnessId;
    fn hooks_rel_path(&self) -> &'static str;
    fn repo_markers(&self) -> &'static [&'static str];
    fn path_binaries(&self) -> &'static [&'static str];
    fn capabilities(&self) -> HarnessCapabilities;
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str>;
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport>;
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport>;
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool>;
    fn stamp(&self, root: &Path) -> Result<Option<String>>;
    fn installed_binaries(&self, root: &Path) -> Vec<String>;
    fn created_by_ratchet(&self, root: &Path) -> bool;
    fn post_sync_note(&self) -> Option<&'static str> {
        None
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        None
    }
    fn sync_shared(&self, _root: &Path, _plan: &Plan) -> Result<Option<SyncReport>> {
        Ok(None)
    }
    fn has_shared_hooks(&self, _root: &Path) -> bool {
        false
    }
    /// Whether `sync_shared` would change the committed file: `None` when
    /// this harness has no `--shared` mode. Writes nothing.
    fn shared_hooks_differ(&self, _root: &Path, _plan: &Plan) -> Result<Option<bool>> {
        Ok(None)
    }
    /// Re-syncs hooks while preserving committed `--shared` mode when active:
    /// calls `sync_shared` if `has_shared_hooks(root)` is true, else `sync_in`.
    fn resync_preserving_mode(
        &self,
        root: &Path,
        plan: &Plan,
        bin: &Path,
        state_dir: &Path,
    ) -> Result<Option<SyncReport>> {
        if self.has_shared_hooks(root) {
            self.sync_shared(root, plan)
        } else {
            self.sync_in(root, plan, bin, state_dir).map(Some)
        }
    }
}

/// Returns the static adapter for `id`.
pub fn adapter(id: HarnessId) -> &'static dyn HarnessAdapter {
    match id {
        HarnessId::Claude => &CLAUDE_ADAPTER,
        HarnessId::Antigravity => &ANTIGRAVITY_ADAPTER,
        HarnessId::Codex => &CODEX_ADAPTER,
        HarnessId::Cursor => &CURSOR_ADAPTER,
        HarnessId::Gemini => &GEMINI_ADAPTER,
        HarnessId::Amp => &AMP_ADAPTER,
        HarnessId::Copilot => &COPILOT_ADAPTER,
        HarnessId::OpenCode => &OPENCODE_ADAPTER,
        HarnessId::Windsurf => &WINDSURF_ADAPTER,
    }
}

/// All 9 harness adapters in canonical order.
pub fn all() -> &'static [&'static dyn HarnessAdapter] {
    &ALL_ADAPTERS
}

fn detect_markers(root: &Path, markers: &[(&'static str, bool)]) -> Vec<&'static str> {
    let mut found = Vec::new();
    for &(marker, is_dir) in markers {
        let p = root.join(marker);
        let hit = if is_dir { p.is_dir() } else { p.is_file() };
        if hit {
            found.push(marker);
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Concrete zero-sized adapter singletons
// ---------------------------------------------------------------------------

struct ClaudeAdapter;
struct AntigravityAdapter;
struct CodexAdapter;
struct CursorAdapter;
struct GeminiAdapter;
struct AmpAdapter;
struct CopilotAdapter;
struct OpenCodeAdapter;
struct WindsurfAdapter;

/// An adapter that leaves a hooks file alone when a symbolic link takes it
/// out of the repository (`paths::leaves_root`).
///
/// Each harness keeps its hooks in a file under the root, and a link there
/// to another file of the repository is followed: the block is merged into
/// the file it names. A link out of the repository is content a clone can
/// bring with it, and following that one would merge the block into, or
/// read handlers from, a file that belongs to something else. Writing is an
/// error that names the link; reading finds no hooks.
struct Guarded<A>(A);

impl<A: HarnessAdapter> Guarded<A> {
    fn refuse(&self, root: &Path, rel: &str) -> Result<()> {
        paths::refuse_link_out(root, rel)
    }

    fn local(&self, root: &Path) -> Result<()> {
        self.refuse(root, self.0.hooks_rel_path())
    }

    fn shared(&self, root: &Path) -> Result<()> {
        self.0.shared_hooks_rel_path().map_or(Ok(()), |rel| self.refuse(root, rel))
    }
}

impl<A: HarnessAdapter> HarnessAdapter for Guarded<A> {
    fn id(&self) -> HarnessId { self.0.id() }
    fn hooks_rel_path(&self) -> &'static str { self.0.hooks_rel_path() }
    fn repo_markers(&self) -> &'static [&'static str] { self.0.repo_markers() }
    fn path_binaries(&self) -> &'static [&'static str] { self.0.path_binaries() }
    fn capabilities(&self) -> HarnessCapabilities { self.0.capabilities() }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> { self.0.detect_in_repo(root) }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        self.local(root)?;
        self.0.sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        self.local(root)?;
        self.0.sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        self.local(root)?;
        self.0.remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        if self.local(root).is_err() {
            return Ok(None);
        }
        self.0.stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        if self.local(root).is_err() {
            return Vec::new();
        }
        self.0.installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool { self.0.created_by_ratchet(root) }
    fn post_sync_note(&self) -> Option<&'static str> { self.0.post_sync_note() }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> { self.0.shared_hooks_rel_path() }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        self.shared(root)?;
        self.0.sync_shared(root, plan)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        self.shared(root).is_ok() && self.0.has_shared_hooks(root)
    }
    fn shared_hooks_differ(&self, root: &Path, plan: &Plan) -> Result<Option<bool>> {
        self.shared(root)?;
        self.0.shared_hooks_differ(root, plan)
    }
    fn resync_preserving_mode(
        &self,
        root: &Path,
        plan: &Plan,
        bin: &Path,
        state_dir: &Path,
    ) -> Result<Option<SyncReport>> {
        if self.has_shared_hooks(root) {
            self.sync_shared(root, plan)
        } else {
            self.sync_in(root, plan, bin, state_dir).map(Some)
        }
    }
}

static CLAUDE_ADAPTER: Guarded<ClaudeAdapter> = Guarded(ClaudeAdapter);
static ANTIGRAVITY_ADAPTER: Guarded<AntigravityAdapter> = Guarded(AntigravityAdapter);
static CODEX_ADAPTER: Guarded<CodexAdapter> = Guarded(CodexAdapter);
static CURSOR_ADAPTER: Guarded<CursorAdapter> = Guarded(CursorAdapter);
static GEMINI_ADAPTER: Guarded<GeminiAdapter> = Guarded(GeminiAdapter);
static AMP_ADAPTER: Guarded<AmpAdapter> = Guarded(AmpAdapter);
static COPILOT_ADAPTER: Guarded<CopilotAdapter> = Guarded(CopilotAdapter);
static OPENCODE_ADAPTER: Guarded<OpenCodeAdapter> = Guarded(OpenCodeAdapter);
static WINDSURF_ADAPTER: Guarded<WindsurfAdapter> = Guarded(WindsurfAdapter);

static ALL_ADAPTERS: [&'static dyn HarnessAdapter; 9] = [
    &CLAUDE_ADAPTER,
    &ANTIGRAVITY_ADAPTER,
    &CODEX_ADAPTER,
    &CURSOR_ADAPTER,
    &GEMINI_ADAPTER,
    &AMP_ADAPTER,
    &COPILOT_ADAPTER,
    &OPENCODE_ADAPTER,
    &WINDSURF_ADAPTER,
];

const FULL_CAPS: HarnessCapabilities = HarnessCapabilities {
    pre_tool_use: true,
    post_tool_use: true,
    stop_block: true,
    session_start: true,
};

const TOOL_ONLY_CAPS: HarnessCapabilities = HarnessCapabilities {
    pre_tool_use: true,
    post_tool_use: true,
    stop_block: false,
    session_start: false,
};

impl HarnessAdapter for ClaudeAdapter {
    fn id(&self) -> HarnessId { HarnessId::Claude }
    fn hooks_rel_path(&self) -> &'static str { paths::SETTINGS_LOCAL_FILE }
    fn repo_markers(&self) -> &'static [&'static str] { &[".claude", "CLAUDE.md", "CLAUDE.local.md"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["claude"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".claude", true), ("CLAUDE.md", false), ("CLAUDE.local.md", false)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        settings::sync_hooks_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        settings::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        settings::remove_hooks_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        settings::installed_stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        settings::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        paths::state_dir(root).join(settings::CREATED_MARKER).exists()
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(settings::SETTINGS_SHARED_FILE)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        settings::sync_shared_in(root, plan).map(Some)
    }
    fn shared_hooks_differ(&self, root: &Path, plan: &Plan) -> Result<Option<bool>> {
        settings::shared_differs(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        settings::has_shared_hooks(root)
    }
}

impl HarnessAdapter for AntigravityAdapter {
    fn id(&self) -> HarnessId { HarnessId::Antigravity }
    fn hooks_rel_path(&self) -> &'static str { antigravity::HOOKS_FILE }
    fn repo_markers(&self) -> &'static [&'static str] { &[".agents", ".agent"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["agy"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".agents", true), (".agent", true)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        antigravity::sync_hooks_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        antigravity::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        antigravity::remove_hooks_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        antigravity::installed_stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        antigravity::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        antigravity::created_by_ratchet(root)
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(antigravity::HOOKS_FILE)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        antigravity::sync_shared(root, plan).map(Some)
    }
    fn shared_hooks_differ(&self, root: &Path, plan: &Plan) -> Result<Option<bool>> {
        antigravity::shared_differs(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        antigravity::has_shared_hooks(root)
    }
}

impl HarnessAdapter for CodexAdapter {
    fn id(&self) -> HarnessId { HarnessId::Codex }
    fn hooks_rel_path(&self) -> &'static str { codex::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".codex"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["codex"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".codex", true)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        codex::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        codex::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        codex::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        codex::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        codex::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        codex::created_by_ratchet(root)
    }
    fn post_sync_note(&self) -> Option<&'static str> {
        Some(codex::POST_SYNC_NOTE)
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(codex::HOOKS_PATH)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        codex::sync_shared(root, plan).map(Some)
    }
    fn shared_hooks_differ(&self, root: &Path, plan: &Plan) -> Result<Option<bool>> {
        codex::shared_differs(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        file_has_shared_hooks(&codex::hooks_path(root))
    }
}

impl HarnessAdapter for CursorAdapter {
    fn id(&self) -> HarnessId { HarnessId::Cursor }
    fn hooks_rel_path(&self) -> &'static str { cursor::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".cursor", ".cursorrules"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["cursor-agent", "cursor"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".cursor", true), (".cursorrules", false)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        cursor::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        cursor::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        cursor::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        cursor::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        cursor::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        cursor::created_by_ratchet(root)
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(cursor::HOOKS_PATH)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        cursor::sync_shared(root, plan).map(Some)
    }
    fn shared_hooks_differ(&self, root: &Path, plan: &Plan) -> Result<Option<bool>> {
        cursor::shared_differs(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        file_has_shared_hooks(&cursor::hooks_path(root))
    }
}

impl HarnessAdapter for GeminiAdapter {
    fn id(&self) -> HarnessId { HarnessId::Gemini }
    fn hooks_rel_path(&self) -> &'static str { gemini::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".gemini", "GEMINI.md"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["gemini"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".gemini", true), ("GEMINI.md", false)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        gemini::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        gemini::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        gemini::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        gemini::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        gemini::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        gemini::created_by_ratchet(root)
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(gemini::HOOKS_PATH)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        gemini::sync_shared(root, plan).map(Some)
    }
    fn shared_hooks_differ(&self, root: &Path, plan: &Plan) -> Result<Option<bool>> {
        gemini::shared_differs(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        file_has_shared_hooks(&gemini::hooks_path(root))
    }
}

impl HarnessAdapter for AmpAdapter {
    fn id(&self) -> HarnessId { HarnessId::Amp }
    fn hooks_rel_path(&self) -> &'static str { amp::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".amp"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["amp"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".amp", true)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        amp::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        amp::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        amp::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        amp::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        amp::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        amp::created_by_ratchet(root)
    }
}

impl HarnessAdapter for CopilotAdapter {
    fn id(&self) -> HarnessId { HarnessId::Copilot }
    fn hooks_rel_path(&self) -> &'static str { copilot::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] {
        &[".github/copilot-instructions.md", ".github/instructions", ".github/hooks"]
    }
    fn path_binaries(&self) -> &'static [&'static str] { &["copilot"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(
            root,
            &[
                (".github/copilot-instructions.md", false),
                (".github/instructions", true),
                (".github/hooks", true),
            ],
        )
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        copilot::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        copilot::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        copilot::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        copilot::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        copilot::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        copilot::created_by_ratchet(root)
    }
}

impl HarnessAdapter for OpenCodeAdapter {
    fn id(&self) -> HarnessId { HarnessId::OpenCode }
    fn hooks_rel_path(&self) -> &'static str { opencode::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".opencode", "opencode.json", "opencode.jsonc"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["opencode"] }
    fn capabilities(&self) -> HarnessCapabilities { TOOL_ONLY_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".opencode", true), ("opencode.json", false), ("opencode.jsonc", false)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        opencode::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        opencode::sync_in(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        opencode::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        opencode::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        opencode::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        opencode::created_by_ratchet(root)
    }
    fn post_sync_note(&self) -> Option<&'static str> {
        Some(opencode::POST_SYNC_NOTE)
    }
}

impl HarnessAdapter for WindsurfAdapter {
    fn id(&self) -> HarnessId { HarnessId::Windsurf }
    fn hooks_rel_path(&self) -> &'static str { windsurf::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".windsurf", ".windsurfrules"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["windsurf"] }
    fn capabilities(&self) -> HarnessCapabilities { TOOL_ONLY_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".windsurf", true), (".windsurfrules", false)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        windsurf::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        windsurf::sync_in(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        windsurf::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        windsurf::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        windsurf::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        windsurf::created_by_ratchet(root)
    }
    fn post_sync_note(&self) -> Option<&'static str> {
        Some(windsurf::POST_SYNC_NOTE)
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(windsurf::HOOKS_PATH)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        windsurf::sync_shared(root, plan).map(Some)
    }
    fn shared_hooks_differ(&self, root: &Path, plan: &Plan) -> Result<Option<bool>> {
        windsurf::shared_differs(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        file_has_shared_hooks(&windsurf::hooks_path(root))
    }
}

/// Brings the local hooks of `adapter` up to date when another version of
/// this binary wrote them: the stamp is `expected` (it covers the rules, not
/// the binary), every handler names the file `bin` is, and the block is
/// still not what this version writes. The block keeps the spelling of the
/// binary it already has (a stable link such as Homebrew's `bin/ratchet`
/// is not replaced by the versioned file it points to). Committed
/// `--shared` hooks, a file with another stamp and handlers that name
/// another binary, or more than one, are left as they are. True when the
/// file changed; a failure changes nothing and is not an error.
pub fn refresh_local_hooks(
    adapter: &dyn HarnessAdapter,
    root: &Path,
    plan: &Plan,
    bin: &Path,
    state_dir: &Path,
    expected: &str,
) -> bool {
    if adapter.has_shared_hooks(root) || adapter.stamp(root).ok().flatten().as_deref() != Some(expected) {
        return false;
    }
    let installed = adapter.installed_binaries(root);
    let Some(named) = installed.first().map(Path::new) else { return false };
    let one_spelling = installed.iter().all(|command| Path::new(command) == named);
    let same_file =
        named == bin || matches!((named.canonicalize(), bin.canonicalize()), (Ok(a), Ok(b)) if a == b);
    one_spelling && same_file && adapter.sync_in(root, plan, named, state_dir).is_ok_and(|report| report.changed)
}

/// Convenience helper: full path to `id`'s hooks file under `root`.
pub fn hooks_path(id: HarnessId, root: &Path) -> PathBuf {
    root.join(id.hooks_rel_path())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::plan_from_bytes;
    use crate::settings::hook_stamp;
    use crate::testutil::temp_dir;

    const SAMPLE_YAML: &str = r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Never use npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;

    fn sample_plan() -> Plan {
        plan_from_bytes(SAMPLE_YAML.as_bytes(), &|_| None).unwrap().plan
    }

    #[test]
    fn parse_canonical_names_aliases_and_lists() {
        for id in HarnessId::ALL {
            assert_eq!(HarnessId::parse(id.as_str()), Some(id));
            assert!(!id.display_name().is_empty());
        }
        assert_eq!(HarnessId::parse("agy"), Some(HarnessId::Antigravity));
        assert_eq!(HarnessId::parse("claude-code"), Some(HarnessId::Claude));
        assert_eq!(HarnessId::parse("cursor-agent"), Some(HarnessId::Cursor));
        assert_eq!(HarnessId::parse("gemini-cli"), Some(HarnessId::Gemini));
        assert_eq!(HarnessId::parse("github-copilot"), Some(HarnessId::Copilot));
        assert_eq!(HarnessId::parse("open-code"), Some(HarnessId::OpenCode));
        assert_eq!(HarnessId::parse("unknown"), None);

        assert_eq!(HarnessId::parse_list("all").unwrap(), HarnessId::ALL.to_vec());
        assert_eq!(
            HarnessId::parse_list("claude, agy, cursor-agent, claude").unwrap(),
            vec![HarnessId::Claude, HarnessId::Antigravity, HarnessId::Cursor]
        );
        assert!(HarnessId::parse_list("").is_err());
        assert!(HarnessId::parse_list("claude,nope").is_err());
    }

    #[test]
    fn all_nine_adapters_sync_sandbox_inspect_and_remove_cleanly() {
        let plan = sample_plan();
        let expected_stamp = hook_stamp(&plan);
        assert_eq!(all().len(), 9);

        for &a in all() {
            let id = a.id();
            let root = temp_dir(&format!("harness-{}", id.as_str()));
            let state = temp_dir(&format!("harness-state-{}", id.as_str()));
            let bin = Path::new("/abs/bin/ratchet");

            let rep = a.sync_for_sandbox(&root, &plan, bin, &state).unwrap();
            assert!(rep.changed, "{id}: expected change on first sync");
            assert!(rep.handlers >= 1, "{id}: expected >= 1 handler");
            assert!(root.join(a.hooks_rel_path()).is_file(), "{id}: hooks file missing");

            assert_eq!(
                a.stamp(&root).unwrap().as_deref(),
                Some(expected_stamp.as_str()),
                "{id}: stamp mismatch"
            );
            assert_eq!(
                a.installed_binaries(&root),
                vec!["/abs/bin/ratchet".to_owned()],
                "{id}: binary extraction mismatch"
            );

            // Harnesses that support session_start must have it installed for sandbox even on action-only plan.
            if a.capabilities().session_start {
                let text = std::fs::read_to_string(root.join(a.hooks_rel_path())).unwrap();
                assert!(
                    text.contains("SessionStart")
                        || text.contains("sessionStart")
                        || text.contains("session.start"),
                    "{id}: sandbox sync must install SessionStart hook:\n{text}"
                );
            } else {
                assert!(a.post_sync_note().is_some(), "{id}: partial harness should have post_sync_note");
            }

            assert!(a.remove_in(&root, &state).unwrap(), "{id}: expected removal");
            assert_eq!(a.stamp(&root).unwrap(), None, "{id}: stamp should be gone after remove");
            assert!(!root.join(a.hooks_rel_path()).exists(), "{id}: file should be deleted after remove");
        }
    }

    #[test]
    fn all_nine_adapters_register_read_tool_fail_closed_and_command_check_hooks() {
        let read_yaml = r#"ratchet: 1
checks:
  - id: no-read-secrets
    kind: action
    from: { source: AGENTS.md, quote: "Never read .env files." }
    level: enforce
    match: { read: ["**/.env*"] }
    message: "Do not read {{file}}."
    tests: { match: [".env"], no_match: ["src/a.ts"] }
"#;
        let read_plan = plan_from_bytes(read_yaml.as_bytes(), &|_| None).unwrap().plan;
        for &a in all() {
            let id = a.id();
            let root = temp_dir(&format!("harness-read-{}", id.as_str()));
            let state = temp_dir(&format!("harness-read-state-{}", id.as_str()));
            let rep = a.sync_in(&root, &read_plan, Path::new("/abs/bin/ratchet"), &state).unwrap();
            assert!(rep.handlers >= 1, "{id}: expected read hook handler");
            let text = std::fs::read_to_string(root.join(a.hooks_rel_path())).unwrap();
            match id {
                // Not filtered by glob: a read through a symlink names the
                // link, so the hook has to see every read.
                HarnessId::Claude => {
                    assert!(text.contains("\"matcher\": \"Read\"") && !text.contains("Read(**/.env*)") && !text.contains("\"if\""), "{text}");
                    // Claude Code's `Grep` tool reads the file its `path` names.
                    assert!(text.contains("\"matcher\": \"Grep\""), "{text}");
                }
                HarnessId::Antigravity => assert!(text.contains("read_file|view_file"), "{text}"),
                HarnessId::Codex => assert!(text.contains("Read|read_file|view_file"), "{text}"),
                HarnessId::Cursor => assert!(text.contains("Read|read_file|view_file"), "{text}"),
                HarnessId::Gemini => assert!(text.contains("read_file|read_many_files"), "{text}"),
                HarnessId::Amp => assert!(text.contains("tool.call"), "{text}"),
                HarnessId::Copilot => assert!(text.contains("preToolUse"), "{text}"),
                HarnessId::OpenCode => assert!(text.contains("tool.execute.before"), "{text}"),
                HarnessId::Windsurf => assert!(text.contains("pre_read_code"), "{text}"),
            }
        }

        let tool_yaml = r#"ratchet: 1
checks:
  - id: no-mcp-prod
    kind: action
    from: { source: AGENTS.md, quote: "Never invoke prod MCP." }
    level: enforce
    fail_closed: true
    match: { tool: ["mcp__prod__*"], pattern: "delete" }
    message: "Prod tool blocked."
    tests: { match: ["mcp__prod__drop"], no_match: ["mcp__dev__get"] }
  - id: lint-cmd
    kind: artifact
    from: { source: AGENTS.md, quote: "Lint must pass." }
    level: enforce
    check: { command: "true" }
    message: "Lint failed."
"#;
        let tool_plan = plan_from_bytes(tool_yaml.as_bytes(), &|_| None).unwrap().plan;
        assert!(tool_plan.has_tool_rules());
        assert!(tool_plan.has_fail_closed());

        for &a in all() {
            let id = a.id();
            let root = temp_dir(&format!("harness-tool-{}", id.as_str()));
            let state = temp_dir(&format!("harness-tool-state-{}", id.as_str()));
            let rep = a.sync_in(&root, &tool_plan, Path::new("/abs/bin/ratchet"), &state).unwrap();
            assert!(rep.handlers >= 1, "{id}: expected tool hook handler");
            let text = std::fs::read_to_string(root.join(a.hooks_rel_path())).unwrap();
            match id {
                HarnessId::Claude => {
                    assert!(text.contains("\"@tool\""), "Claude wildcard tool handler should tag --pattern @tool:\n{text}");
                    assert!(text.contains("\"timeout\": 15"), "Stop timeout should bump to 15s for command checks:\n{text}");
                }
                HarnessId::Antigravity => assert!(text.contains("\"matcher\": \".*\""), "{text}"),
                HarnessId::Codex => assert!(text.contains("\"PreToolUse\"") && !text.contains("\"matcher\":"), "{text}"),
                HarnessId::Cursor => {
                    assert!(text.contains("\"preToolUse\""), "{text}");
                    assert!(text.contains("\"failClosed\": true"), "Cursor failClosed should reflect plan:\n{text}");
                }
                HarnessId::Gemini => assert!(text.contains("\"matcher\": \"*\"") && text.contains("ratchet-before-tool"), "{text}"),
                HarnessId::Amp => assert!(text.contains("tool.call"), "{text}"),
                HarnessId::Copilot => assert!(text.contains("preToolUse"), "{text}"),
                HarnessId::OpenCode => assert!(text.contains("tool.execute.before"), "{text}"),
                HarnessId::Windsurf => assert!(text.contains("pre_mcp_tool_use"), "{text}"),
            }
        }
    }

    #[test]
    fn sync_shared_covers_six_repo_committable_harnesses() {
        let plan = sample_plan();
        let expected_stamp = hook_stamp(&plan);

        for &a in all() {
            let id = a.id();
            let root = temp_dir(&format!("harness-shared-{}", id.as_str()));
            match id {
                HarnessId::Claude
                | HarnessId::Antigravity
                | HarnessId::Codex
                | HarnessId::Cursor
                | HarnessId::Gemini
                | HarnessId::Windsurf => {
                    let rel = a.shared_hooks_rel_path().expect("expected shared path");
                    let rep1 = a.sync_shared(&root, &plan).unwrap().expect("expected report");
                    assert!(rep1.changed, "{id}: first shared sync should change");
                    assert!(rep1.handlers >= 1, "{id}: expected >= 1 handler");
                    assert_eq!(rep1.stamp, expected_stamp);

                    let text = std::fs::read_to_string(root.join(rel)).unwrap();
                    let expected_escaped = serde_json::to_string(settings::SHARED_HOOK_PREFIX).unwrap();
                    let expected_inner = expected_escaped.trim_matches('"');
                    assert!(text.contains(expected_inner), "{id}: missing shared wrapper:\n{text}");

                    // Second shared sync is idempotent.
                    let rep2 = a.sync_shared(&root, &plan).unwrap().expect("expected report");
                    assert!(!rep2.changed, "{id}: second shared sync should be unchanged");

                    // Shared hooks resolve `ratchet` from PATH, not a hardcoded binary path.
                    assert!(a.has_shared_hooks(&root), "{id}: has_shared_hooks should be true");
                    assert_eq!(a.stamp(&root).unwrap().as_deref(), Some(expected_stamp.as_str()));
                    assert!(a.installed_binaries(&root).is_empty(), "{id}: shared hooks should not report hardcoded binaries");
                }
                _ => {
                    assert!(a.shared_hooks_rel_path().is_none(), "{id}: unexpected shared path");
                    assert!(a.sync_shared(&root, &plan).unwrap().is_none(), "{id}: expected None");
                }
            }
        }
    }

    #[test]
    fn resync_preserving_mode_keeps_shared_and_updates_local() {
        let plan1 = sample_plan();
        let plan2 = plan_from_bytes(
            SAMPLE_YAML.replace("level: enforce", "level: warn").as_bytes(),
            &|_| None,
        )
        .unwrap()
        .plan;
        let stamp2 = hook_stamp(&plan2);
        let bin = Path::new("/abs/bin/ratchet");

        for id in [HarnessId::Claude, HarnessId::Codex, HarnessId::Cursor, HarnessId::Gemini, HarnessId::Windsurf] {
            let root = temp_dir(&format!("harness-resync-shared-{}", id.as_str()));
            let state = temp_dir(&format!("harness-resync-state-{}", id.as_str()));
            id.sync_shared(&root, &plan1).unwrap().unwrap();
            assert!(id.has_shared_hooks(&root));

            // Re-syncing with an updated plan must preserve shared mode and never write local binary paths.
            let rep = id.resync_preserving_mode(&root, &plan2, bin, &state).unwrap().unwrap();
            assert!(rep.changed, "{id}: expected shared resync to update stamp");
            assert_eq!(rep.stamp, stamp2);
            assert!(id.has_shared_hooks(&root), "{id}: shared mode must be preserved");
            assert!(id.installed_binaries(&root).is_empty(), "{id}: must not overwrite shared hooks with local binary");
            if id == HarnessId::Claude {
                assert!(!root.join(paths::SETTINGS_LOCAL_FILE).exists(), "Claude shared resync must not create settings.local.json");
            }
        }

        // Local hooks stay local.
        let root = temp_dir("harness-resync-local");
        let state = temp_dir("harness-resync-local-state");
        HarnessId::Codex.sync_in(&root, &plan1, bin, &state).unwrap();
        let rep = HarnessId::Codex.resync_preserving_mode(&root, &plan2, bin, &state).unwrap().unwrap();
        assert!(rep.changed);
        assert_eq!(rep.stamp, stamp2);
        assert!(!HarnessId::Codex.has_shared_hooks(&root));
        assert_eq!(HarnessId::Codex.installed_binaries(&root), vec!["/abs/bin/ratchet".to_owned()]);

        // CodexAdapter exposes its post_sync_note.
        assert_eq!(HarnessId::Codex.post_sync_note(), Some(codex::POST_SYNC_NOTE));
    }
}
