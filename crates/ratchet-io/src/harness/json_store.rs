//! Shared JSON hook-file engine and command-line quoting/parsing helpers used
//! across all JSON-based harness adapters (`settings`, `antigravity`, `codex`,
//! `cursor`, `gemini`, `copilot`, `windsurf`).

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};

use crate::settings::{self, SyncReport};
use crate::state;

/// Per-harness state-directory markers used to track files/directories created
/// by Ratchet and preserve the user's original file bytes for restoration.
#[derive(Debug, Clone, Copy)]
pub struct FileMarkers {
    /// Marker written when Ratchet created the hooks file itself.
    pub created: &'static str,
    /// Marker written when Ratchet created the hooks file's immediate parent dir.
    pub dir_created: &'static str,
    /// Optional `(marker_name, repo_rel_dir)` for a second ancestor dir created
    /// by Ratchet (e.g. `.github` for `.github/hooks/ratchet.json`).
    pub ancestor_dir: Option<(&'static str, &'static str)>,
    /// File name storing the user's original bytes before Ratchet's first edit.
    pub backup: &'static str,
    /// When true, `{"version": 1}` is treated as empty on removal and a
    /// Ratchet-added `"version"` field is ignored when comparing against backup.
    pub strip_added_version_1: bool,
}

// ---------------------------------------------------------------------------
// Command quoting & parsing (POSIX + Windows)
// ---------------------------------------------------------------------------

/// POSIX single-quoting: safe for any path under `sh -c`.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Windows double-quoting: safe for paths with spaces/backslashes under
/// `cmd.exe`, PowerShell, CreateProcess, and Git Bash.
pub fn cmd_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\\\""))
}

/// Quotes a local Ratchet binary path for shell hook commands on the current
/// platform: double-quoted on Windows (`cmd_quote`), POSIX single-quoted on
/// Unix (`sh_quote`).
pub fn quote_hook_binary(s: &str) -> String {
    #[cfg(windows)]
    {
        cmd_quote(s)
    }
    #[cfg(not(windows))]
    {
        sh_quote(s)
    }
}

/// Builds a local shell hook command: `<quoted-binary> hook <event> --harness <harness> --stamp <stamp>`.
pub fn format_hook_command(binary: &str, event: &str, harness_arg: &str, stamp: &str) -> String {
    format!("{} hook {event} --harness {harness_arg} --stamp {stamp}", quote_hook_binary(binary))
}

/// Builds a team-shared shell hook command using `settings::shared_hook_command`.
pub fn format_shared_command(event: &str, harness_arg: &str, stamp: &str) -> String {
    settings::shared_hook_command(&["hook", event, "--harness", harness_arg, "--stamp", stamp])
}

/// True when `words` contains the adjacent pair `[flag, expected]`.
pub fn has_flag_pair(words: &[&str], flag: &str, expected: &str) -> bool {
    words.windows(2).any(|w| w[0] == flag && w[1] == expected)
}

/// True when `cmd` invokes `ratchet hook ... --harness <harness_arg> --stamp ...`.
pub fn is_ratchet_command(cmd: &str, harness_arg: &str) -> bool {
    let words: Vec<&str> = cmd.split_whitespace().collect();
    words.contains(&"hook")
        && has_flag_pair(&words, "--harness", harness_arg)
        && words.contains(&"--stamp")
}

/// Extracts the `--stamp <hex>` token from a hook command string.
pub fn extract_stamp_from_command(cmd: &str) -> Option<String> {
    let mut words = cmd.split_whitespace();
    if words.any(|w| w == "--stamp") {
        return words.next().map(|s| s.trim_matches(['\'', '"']).to_owned());
    }
    None
}

/// Extracts the unquoted binary path from a local hook command string (supports
/// both POSIX single-quoted and Windows double-quoted binaries, and the `exec`
/// before Cursor's). Returns `None` for team-shared `PATH`-resolved wrapper
/// commands.
pub fn extract_binary_from_command(cmd: &str) -> Option<String> {
    if settings::is_shared_hook_command(cmd) {
        return None;
    }
    let cmd = cmd.strip_prefix("exec ").unwrap_or(cmd);
    if let Some(rest) = cmd.strip_prefix('\'') {
        return rest.split_once("' hook ").map(|(bin, _)| bin.replace("'\\''", "'"));
    }
    if let Some(rest) = cmd.strip_prefix('"') {
        return rest.split_once("\" hook ").map(|(bin, _)| bin.replace("\\\"", "\""));
    }
    cmd.split_whitespace().next().map(str::to_owned)
}

// ---------------------------------------------------------------------------
// JSON file reading, rendering, and shared-hook inspection
// ---------------------------------------------------------------------------

/// Follows symlinks when `path` already exists; returns `path` as-is otherwise.
pub fn target_path(path: PathBuf) -> PathBuf {
    path.canonicalize().unwrap_or(path)
}

/// Reads and parses a JSON object file. Returns `Ok(None)` when the file does
/// not exist; treats an empty/whitespace-only file as `{}`. Errors on invalid
/// JSON or non-object top-level values.
pub fn read_json_object(path: &Path) -> Result<Option<(String, Value)>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let value = if text.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_str(&text)
            .with_context(|| format!("{} is not valid JSON; fix or remove it", path.display()))?
    };
    if !value.is_object() {
        bail!("{} is not a JSON object; fix or remove it", path.display());
    }
    Ok(Some((text, value)))
}

/// Pretty-prints `value` with two-space indentation and a trailing newline.
pub fn render_json(value: &Value) -> Result<String> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    Ok(text)
}

/// True when any string leaf inside `val` is a team-shared Ratchet hook wrapper.
pub fn json_contains_shared_hook(val: &Value) -> bool {
    match val {
        Value::String(s) => settings::is_shared_hook_command(s),
        Value::Array(arr) => arr.iter().any(json_contains_shared_hook),
        Value::Object(map) => map.values().any(json_contains_shared_hook),
        _ => false,
    }
}

/// True when the JSON object at `path` contains a team-shared Ratchet hook wrapper.
pub fn file_has_shared_hooks(path: &Path) -> bool {
    let path = target_path(path.to_path_buf());
    read_json_object(&path)
        .ok()
        .flatten()
        .is_some_and(|(_, doc)| json_contains_shared_hook(&doc))
}

// ---------------------------------------------------------------------------
// Generic hooks-block manipulation (flat arrays & nested matcher groups)
// ---------------------------------------------------------------------------

/// Appends `(event, entry)` pairs into `doc["hooks"][event]`, optionally
/// inserting `"version": 1` when absent. Preserves all foreign keys/entries.
pub fn insert_event_entries(
    mut out: Value,
    entries: Vec<(&'static str, Value)>,
    ensure_version_1: bool,
) -> Value {
    if entries.is_empty() {
        return out;
    }
    if !out.is_object() {
        out = Value::Object(Map::new());
    }
    let Some(root) = out.as_object_mut() else { return out };
    if ensure_version_1 {
        root.entry("version").or_insert_with(|| json!(1));
    }
    let hooks = root.entry("hooks").or_insert_with(|| Value::Object(Map::new()));
    if !hooks.is_object() {
        *hooks = Value::Object(Map::new());
    }
    let Some(hooks) = hooks.as_object_mut() else { return out };
    for (event, entry) in entries {
        let slot = hooks.entry(event).or_insert_with(|| Value::Array(Vec::new()));
        if !slot.is_array() {
            *slot = Value::Array(Vec::new());
        }
        if let Some(list) = slot.as_array_mut() {
            list.push(entry);
        }
    }
    out
}

/// Strips matching entries from a flat `{ "hooks": { "<event>": [ entry, ... ] } }`
/// document, removing emptied events and an emptied `"hooks"` object with
/// `shift_remove` to preserve JSON key order.
pub fn strip_flat_entries(doc: &Value, is_mine: impl Fn(&Value) -> bool) -> Value {
    let mut out = doc.clone();
    let Some(hooks) = out.get_mut("hooks").and_then(Value::as_object_mut) else { return out };
    let mut touched = false;
    let mut emptied_events = Vec::new();
    for (event, entries) in hooks.iter_mut() {
        let Some(entries) = entries.as_array_mut() else { continue };
        let before = entries.len();
        entries.retain(|e| !is_mine(e));
        if entries.len() != before {
            touched = true;
            if entries.is_empty() {
                emptied_events.push(event.clone());
            }
        }
    }
    for event in emptied_events {
        hooks.shift_remove(&event);
    }
    if touched && hooks.is_empty() {
        if let Some(root) = out.as_object_mut() {
            root.shift_remove("hooks");
        }
    }
    out
}

/// Strips matching handlers from a nested
/// `{ "hooks": { "<event>": [ { "hooks": [ handler, ... ] }, ... ] } }`
/// document, using `shift_remove` to preserve JSON key order.
pub fn strip_nested_handlers(doc: &Value, is_mine: impl Fn(&Value) -> bool) -> Value {
    let mut out = doc.clone();
    let Some(hooks) = out.get_mut("hooks").and_then(Value::as_object_mut) else { return out };
    let mut touched = false;
    let mut emptied_events = Vec::new();
    for (event, entries) in hooks.iter_mut() {
        let Some(entries) = entries.as_array_mut() else { continue };
        let mut event_touched = false;
        entries.retain_mut(|entry| {
            let Some(list) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = list.len();
            list.retain(|h| !is_mine(h));
            if list.len() == before {
                return true;
            }
            event_touched = true;
            !list.is_empty()
        });
        if event_touched {
            touched = true;
            if entries.is_empty() {
                emptied_events.push(event.clone());
            }
        }
    }
    for event in emptied_events {
        hooks.shift_remove(&event);
    }
    if touched && hooks.is_empty() {
        if let Some(root) = out.as_object_mut() {
            root.shift_remove("hooks");
        }
    }
    out
}

/// Finds the first stamp across a flat `hooks.<event>[]` document.
pub fn find_flat_stamp(doc: &Value, extract: impl Fn(&Value) -> Option<String>) -> Option<String> {
    let hooks = doc.get("hooks")?.as_object()?;
    hooks.values().filter_map(Value::as_array).flatten().find_map(extract)
}

/// Collects sorted, deduplicated binaries across a flat `hooks.<event>[]` document.
pub fn find_flat_binaries(doc: &Value, extract: impl Fn(&Value) -> Option<String>) -> Vec<String> {
    let Some(hooks) = doc.get("hooks").and_then(Value::as_object) else { return Vec::new() };
    let mut out: Vec<String> =
        hooks.values().filter_map(Value::as_array).flatten().filter_map(extract).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Finds the first stamp across a nested `hooks.<event>[].hooks[]` document.
pub fn find_nested_stamp(doc: &Value, extract: impl Fn(&Value) -> Option<String>) -> Option<String> {
    let hooks = doc.get("hooks")?.as_object()?;
    hooks
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|entry| entry.get("hooks")?.as_array())
        .flatten()
        .find_map(extract)
}

/// Collects sorted, deduplicated binaries across a nested `hooks.<event>[].hooks[]` document.
pub fn find_nested_binaries(doc: &Value, extract: impl Fn(&Value) -> Option<String>) -> Vec<String> {
    let Some(hooks) = doc.get("hooks").and_then(Value::as_object) else { return Vec::new() };
    let mut out: Vec<String> = hooks
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|entry| entry.get("hooks").and_then(Value::as_array))
        .flatten()
        .filter_map(extract)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

// ---------------------------------------------------------------------------
// Unified atomic sync / shared-sync / remove file engine
// ---------------------------------------------------------------------------

fn is_effectively_empty(value: &Value, strip_version_1: bool) -> bool {
    let Some(map) = value.as_object() else { return false };
    map.is_empty() || (strip_version_1 && map.len() == 1 && map.get("version") == Some(&json!(1)))
}

/// Atomically syncs a local JSON hooks file with created/dir markers and
/// original-bytes backup in `state_dir`.
pub fn sync_json_file(
    root: &Path,
    rel_path: &str,
    state_dir: &Path,
    markers: &FileMarkers,
    stamp: String,
    apply: impl FnOnce(&Value) -> (Value, usize, usize),
    is_untouched_by_ratchet: impl FnOnce(&Value) -> bool,
) -> Result<SyncReport> {
    let path = target_path(root.join(rel_path));
    let existing = read_json_object(&path)?;
    let (old_text, old_value) = match &existing {
        Some((t, v)) => (Some(t.as_str()), v.clone()),
        None => (None, Value::Object(Map::new())),
    };
    let (new_value, handlers, sync_handlers) = apply(&old_value);
    let mut report = SyncReport { changed: false, handlers, sync_handlers, stamp };
    if new_value == old_value && existing.is_some() {
        return Ok(report);
    }
    match &existing {
        None => {
            if handlers == 0 {
                return Ok(report);
            }
            let ancestor_missing = markers
                .ancestor_dir
                .map(|(marker, rel)| (marker, !root.join(rel).exists()));
            let parent_missing = path.parent().is_some_and(|p| !p.exists());
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            if std::fs::create_dir_all(state_dir).is_ok() {
                let _ = std::fs::write(state_dir.join(markers.created), b"");
                if parent_missing {
                    let _ = std::fs::write(state_dir.join(markers.dir_created), b"");
                }
                if let Some((marker, true)) = ancestor_missing {
                    let _ = std::fs::write(state_dir.join(marker), b"");
                }
            }
        }
        Some((text, value)) if is_untouched_by_ratchet(value) => {
            if std::fs::create_dir_all(state_dir).is_ok() {
                let _ = std::fs::write(state_dir.join(markers.backup), text.as_bytes());
            }
        }
        Some(_) => {}
    }
    let new_text = render_json(&new_value)?;
    if old_text != Some(new_text.as_str()) {
        state::write_atomic(&path, new_text.as_bytes())?;
        report.changed = true;
    }
    Ok(report)
}

/// Atomically syncs a committed team-shared JSON hooks file without touching
/// local state markers or `.git/info/exclude`.
pub fn sync_shared_json_file(
    root: &Path,
    rel_path: &str,
    stamp: String,
    apply: impl FnOnce(&Value) -> (Value, usize, usize),
) -> Result<SyncReport> {
    shared_json_file(root, rel_path, stamp, apply, true)
}

/// Whether [`sync_shared_json_file`] would change the file. Writes nothing.
pub fn shared_json_file_differs(
    root: &Path,
    rel_path: &str,
    apply: impl FnOnce(&Value) -> (Value, usize, usize),
) -> Result<bool> {
    Ok(shared_json_file(root, rel_path, String::new(), apply, false)?.changed)
}

fn shared_json_file(
    root: &Path,
    rel_path: &str,
    stamp: String,
    apply: impl FnOnce(&Value) -> (Value, usize, usize),
    write: bool,
) -> Result<SyncReport> {
    let path = target_path(root.join(rel_path));
    let existing = read_json_object(&path)?;
    let (old_text, old_value) = match &existing {
        Some((t, v)) => (Some(t.as_str()), v.clone()),
        None => (None, Value::Object(Map::new())),
    };
    let (new_value, handlers, sync_handlers) = apply(&old_value);
    let mut report = SyncReport { changed: false, handlers, sync_handlers, stamp };
    if new_value == old_value && existing.is_some() {
        return Ok(report);
    }
    if existing.is_none() && handlers == 0 {
        return Ok(report);
    }
    let new_text = render_json(&new_value)?;
    if old_text != Some(new_text.as_str()) {
        if write {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            state::write_atomic(&path, new_text.as_bytes())?;
        }
        report.changed = true;
    }
    Ok(report)
}

/// Removes Ratchet's entries from a JSON hooks file, deleting the file (and
/// Ratchet-created parent directories) if empty, or restoring original backup
/// bytes when nothing else changed.
pub fn remove_json_file(
    root: &Path,
    rel_path: &str,
    state_dir: &Path,
    markers: &FileMarkers,
    strip: impl FnOnce(&Value) -> Value,
) -> Result<bool> {
    let path = target_path(root.join(rel_path));
    let Some((old_text, old_value)) = read_json_object(&path)? else { return Ok(false) };
    let new_value = strip(&old_value);
    if new_value == old_value {
        return Ok(false);
    }
    let marker = state_dir.join(markers.created);
    if is_effectively_empty(&new_value, markers.strip_added_version_1) && marker.exists() {
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        let _ = std::fs::remove_file(&marker);
        let dir_marker = state_dir.join(markers.dir_created);
        if dir_marker.exists() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::remove_dir(parent); // only when empty
            }
            let _ = std::fs::remove_file(&dir_marker);
        }
        if let Some((ancestor_marker, ancestor_rel)) = markers.ancestor_dir {
            let am = state_dir.join(ancestor_marker);
            if am.exists() {
                let _ = std::fs::remove_dir(root.join(ancestor_rel));
                let _ = std::fs::remove_file(&am);
            }
        }
        return Ok(true);
    }
    let backup = state_dir.join(markers.backup);
    if let Ok(original) = std::fs::read_to_string(&backup) {
        let original_value = if original.trim().is_empty() {
            Some(Value::Object(Map::new()))
        } else {
            serde_json::from_str::<Value>(&original).ok()
        };
        let matches_backup = if original_value.as_ref() == Some(&new_value) {
            true
        } else if markers.strip_added_version_1
            && original_value.as_ref().and_then(|o| o.get("version")).is_none()
        {
            let mut stripped = new_value.clone();
            if let Some(map) = stripped.as_object_mut() {
                map.shift_remove("version");
            }
            original_value.as_ref() == Some(&stripped)
        } else {
            false
        };
        if matches_backup {
            if original != old_text {
                state::write_atomic(&path, original.as_bytes())?;
            }
            let _ = std::fs::remove_file(&backup);
            return Ok(true);
        }
    }
    let new_text = render_json(&new_value)?;
    if new_text != old_text {
        state::write_atomic(&path, new_text.as_bytes())?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_and_extract_round_trip_posix_and_windows_binaries() {
        let posix_path = "/Users/o'reilly/my bin/ratchet";
        let posix_cmd = format!("{} hook PreToolUse --harness codex --stamp 0123456789abcdef", sh_quote(posix_path));
        assert!(is_ratchet_command(&posix_cmd, "codex"));
        assert_eq!(extract_stamp_from_command(&posix_cmd).as_deref(), Some("0123456789abcdef"));
        assert_eq!(extract_binary_from_command(&posix_cmd).as_deref(), Some(posix_path));
        assert_eq!(extract_binary_from_command(&format!("exec {posix_cmd}")).as_deref(), Some(posix_path));

        let win_path = r"C:\Program Files\Ratchet\ratchet.exe";
        let win_cmd = format!("{} hook PreToolUse --harness codex --stamp deadbeefcafebabe", cmd_quote(win_path));
        assert!(is_ratchet_command(&win_cmd, "codex"));
        assert_eq!(extract_stamp_from_command(&win_cmd).as_deref(), Some("deadbeefcafebabe"));
        assert_eq!(extract_binary_from_command(&win_cmd).as_deref(), Some(win_path));

        // Shared wrapper commands report no hardcoded binary.
        let shared = format_shared_command("PreToolUse", "codex", "0123456789abcdef");
        assert!(is_ratchet_command(&shared, "codex"));
        assert_eq!(extract_stamp_from_command(&shared).as_deref(), Some("0123456789abcdef"));
        assert_eq!(extract_binary_from_command(&shared), None);
    }
}
