//! Read-only parser for local agent session transcripts across multiple
//! harnesses (Claude Code, Antigravity, Codex CLI, Cursor, Copilot CLI,
//! Gemini CLI, and OpenCode stream JSON).
//!
//! Bounded at `MAX_TOTAL_BYTES` (64 MiB) total read across all files;
//! malformed JSON lines, unreadable files, and unknown tool payloads are
//! skipped gracefully.

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::LazyLock;
use std::time::UNIX_EPOCH;

use memchr::memmem::Finder;
use serde_json::Value;

use crate::paths;

/// Total byte cap across all scanned transcript files (64 MiB).
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum bytes read for any single JSONL line (2 MiB).
const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum size of a session that is one JSON document (Gemini CLI's
/// `session-*.json`): a part of one cannot be parsed, so a larger one is left
/// out whole and `TranscriptScan::truncated` is set.
const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum Antigravity brain conversation directories inspected per brain root.
const MAX_AGY_CONVERSATIONS: usize = 64;
/// Maximum Antigravity provider directories inspected under `~/.t3/userdata/providers/antigravity`.
const MAX_AGY_PROVIDERS: usize = 16;
/// Maximum candidate files/sessions probed per harness during repo-scoped discovery.
const MAX_HARNESS_SESSIONS: usize = 64;
/// Maximum bytes probed from a transcript file to verify it belongs to `root`.
const MAX_PROBE_BYTES: usize = 128 * 1024;

/// The kind of tool call extracted from a session transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptActionKind {
    /// A shell command (`Bash`, `run_command`, `shell_command`, `exec_command`, etc.).
    Bash { command: String },
    /// A file write/edit (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`,
    /// normalized from harness-specific tool names such as `write_file`,
    /// `edit_file`, `apply_patch`, `StrReplace`, `replace`, `create_file`).
    Write { tool: String, file_path: String },
}

/// One action extracted from a local agent session transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptAction {
    /// Session identifier (from the record's `sessionId`/`session_id`, or a
    /// path-derived fallback).
    pub session_id: String,
    /// Optional timestamp string from the transcript record.
    pub timestamp: Option<String>,
    pub kind: TranscriptActionKind,
}

/// Result of scanning one or more transcript directories/files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TranscriptScan {
    /// Number of session files opened and scanned.
    pub sessions_scanned: usize,
    /// Extracted actions in scan order.
    pub actions: Vec<TranscriptAction>,
    /// Total bytes read across all files.
    pub bytes_read: u64,
    /// True when the `max_bytes` budget was reached before all files finished,
    /// or a session was left out for its size (`MAX_DOCUMENT_BYTES`).
    pub truncated: bool,
}

/// Computes Claude Code's project directory slug for `root`: canonical path
/// with every character outside `[A-Za-z0-9-]` replaced by `-`.
pub fn claude_project_slug(root: &Path) -> String {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let text = canonical.to_string_lossy();
    text.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect()
}

/// Extracts all target file paths from an `apply_patch` patch body
/// (`*** Add File:`, `*** Update File:`, `*** Delete File:`, `*** Move to:`).
/// Preserves order and deduplicates paths.
pub fn extract_apply_patch_paths(patch: &str) -> Vec<String> {
    ratchet_shell::apply_patch_paths(patch)
}

/// Parses a JSONL stream (or single Gemini session JSON document) in memory
/// into `TranscriptAction`s. Reusable by `ratchet-modeltest` and `ratchet-hook`.
pub fn parse_stream_actions(bytes: &[u8]) -> Vec<TranscriptAction> {
    let mut out = Vec::new();
    for raw_line in bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line.len() > MAX_LINE_BYTES {
            continue;
        }
        parse_line(line, "stream", &mut out);
    }
    if out.is_empty() && bytes.len() <= MAX_DOCUMENT_BYTES {
        let trimmed = trim_ascii_whitespace(bytes);
        if trimmed.starts_with(b"{") && contains_bytes(trimmed, b"\"messages\"") {
            if let Ok(val) = serde_json::from_slice::<Value>(trimmed) {
                extract_gemini_session(&val, "stream", &mut out);
            }
        }
    }
    out
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_first() {
        if b.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = bytes.split_last() {
        if b.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Builds normalized repo-root path byte needles (canonical and raw) used to
/// match transcripts to a specific target repository `root`.
fn repo_path_needles(root: &Path) -> Vec<Vec<u8>> {
    let mut needles: Vec<Vec<u8>> = Vec::new();
    let mut push_str = |raw: &str| {
        let trimmed = raw.trim_end_matches(['/', '\\']);
        if trimmed.len() < 2 {
            return;
        }
        let mut add = |s: &str| {
            let bytes = s.as_bytes().to_vec();
            if !needles.contains(&bytes) {
                needles.push(bytes);
            }
        };
        add(trimmed);
        if trimmed.contains('\\') {
            // JSONL transcripts escape backslashes (`C:\\repo`) or normalize to `/` (`C:/repo`).
            add(&trimmed.replace('\\', "\\\\"));
            add(&trimmed.replace('\\', "/"));
        }
    };
    let mut push = |p: &Path| {
        let s = p.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            push_str(stripped);
        }
        push_str(&s);
    };
    if let Ok(canon) = root.canonicalize() {
        push(&canon);
    }
    push(root);
    needles
}

fn is_path_boundary(b: u8) -> bool {
    matches!(
        b,
        b'/' | b'\\' | b'"' | b'\'' | b' ' | b'\t' | b'\n' | b'\r' | b',' | b'}' | b']' | b':' | b';'
    )
}

/// True when `haystack` contains `needle` followed by a path/token boundary,
/// preventing `/tmp/app` from matching `/tmp/app-v2`. The end of `haystack`
/// is a boundary only when it is the end of the file (`at_end`).
fn contains_path_needle(haystack: &[u8], needle: &[u8], at_end: bool) -> bool {
    let Some(&first) = needle.first() else { return false };
    if needle.len() > haystack.len() {
        return false;
    }
    let last_start = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        match haystack[i..=last_start].iter().position(|&b| b == first) {
            Some(rel) => {
                let idx = i + rel;
                if &haystack[idx..idx + needle.len()] == needle {
                    let after = idx + needle.len();
                    if haystack.get(after).map_or(at_end, |b| is_path_boundary(*b)) {
                        return true;
                    }
                }
                i = idx + 1;
            }
            None => return false,
        }
    }
    false
}

/// Probes the first `MAX_PROBE_BYTES` of `path` for any repo path needle.
fn file_matches_repo(path: &Path, needles: &[Vec<u8>]) -> bool {
    if needles.is_empty() {
        return false;
    }
    let Ok(mut file) = File::open(path) else { return false };
    let max_needle = needles.iter().map(Vec::len).max().unwrap_or(0);
    let overlap = max_needle.saturating_add(1);
    const CHUNK: usize = 16 * 1024;
    let mut buf = Vec::with_capacity(CHUNK + overlap);
    let mut chunk = [0u8; CHUNK];
    let mut total_read = 0usize;

    while total_read < MAX_PROBE_BYTES {
        let to_read = CHUNK.min(MAX_PROBE_BYTES - total_read);
        let Ok(n) = file.read(&mut chunk[..to_read]) else { break };
        total_read += n;
        buf.extend_from_slice(&chunk[..n]);
        // A path at the end of a chunk is still in `buf` when the next one
        // says what comes after it.
        if needles.iter().any(|needle| contains_path_needle(&buf, needle, n == 0)) {
            return true;
        }
        if n == 0 {
            break;
        }
        if buf.len() > overlap {
            let drain_to = buf.len() - overlap;
            buf.drain(..drain_to);
        }
    }
    false
}

fn file_mtime(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Probes an Antigravity `logs_dir` transcript file for any `root` needle.
fn antigravity_logs_matches_repo(logs_dir: &Path, needles: &[Vec<u8>]) -> bool {
    let compact = logs_dir.join("transcript.jsonl");
    if compact.is_file() {
        return file_matches_repo(&compact, needles);
    }
    let full = logs_dir.join("transcript_full.jsonl");
    if full.is_file() {
        return file_matches_repo(&full, needles);
    }
    false
}

fn collect_antigravity_brain_dirs(
    brain_root: &Path,
    needles: &[Vec<u8>],
    out: &mut Vec<PathBuf>,
    limit: usize,
) {
    let Ok(rd) = fs::read_dir(brain_root) else { return };
    let mut convs: Vec<(u64, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        if !kind.is_dir() {
            continue;
        }
        let logs = entry.path().join(".system_generated").join("logs");
        if fs::symlink_metadata(&logs).is_ok_and(|m| m.is_dir()) {
            let mtime = file_mtime(&entry.path());
            convs.push((mtime, logs));
        }
    }
    convs.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, logs) in convs.into_iter().take(limit) {
        if !out.contains(&logs) && antigravity_logs_matches_repo(&logs, needles) {
            out.push(logs);
        }
    }
}

fn discover_antigravity_dirs_in_home(home: &Path, root: &Path, out: &mut Vec<PathBuf>) {
    let needles = repo_path_needles(root);
    if needles.is_empty() {
        return;
    }

    let gemini_brain = home.join(".gemini").join("antigravity").join("brain");
    if fs::symlink_metadata(&gemini_brain).is_ok_and(|m| m.is_dir()) {
        collect_antigravity_brain_dirs(&gemini_brain, &needles, out, MAX_AGY_CONVERSATIONS);
    }

    let t3_providers = home.join(".t3").join("userdata").join("providers").join("antigravity");
    if let Ok(rd) = fs::read_dir(&t3_providers) {
        let mut count = 0usize;
        for entry in rd.flatten() {
            if count >= MAX_AGY_PROVIDERS {
                break;
            }
            let Ok(kind) = entry.file_type() else { continue };
            if !kind.is_dir() {
                continue;
            }
            count += 1;
            let brain = entry.path().join("antigravity-acp").join("brain");
            if fs::symlink_metadata(&brain).is_ok_and(|m| m.is_dir()) {
                collect_antigravity_brain_dirs(&brain, &needles, out, MAX_AGY_CONVERSATIONS);
            }
        }
    }
}

/// Discovers Codex CLI rollout files under `~/.codex/sessions/**/rollout-*.jsonl`
/// scoped to `root` by probing the initial session metadata / lines.
fn discover_codex_files_in_home(home: &Path, root: &Path, out: &mut Vec<PathBuf>) {
    let needles = repo_path_needles(root);
    if needles.is_empty() {
        return;
    }
    let sessions_root = home.join(".codex").join("sessions");
    if !fs::symlink_metadata(&sessions_root).is_ok_and(|m| m.is_dir()) {
        return;
    }
    let mut candidates: Vec<(u64, PathBuf)> = Vec::new();
    collect_matching_files_recursive(&sessions_root, 0, 4, &mut candidates, &|name| {
        name.starts_with("rollout-") && name.ends_with(".jsonl")
    });
    candidates.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, path) in candidates.into_iter().take(MAX_HARNESS_SESSIONS) {
        if !out.contains(&path) && file_matches_repo(&path, &needles) {
            out.push(path);
        }
    }
}

/// Discovers Cursor agent transcripts under `~/.cursor/projects/*/agent-transcripts/*/*.jsonl`
/// scoped to `root` (matching project slug or probing transcript content).
fn discover_cursor_files_in_home(home: &Path, root: &Path, out: &mut Vec<PathBuf>) {
    let needles = repo_path_needles(root);
    if needles.is_empty() {
        return;
    }
    let slug = claude_project_slug(root);
    let trimmed_slug = slug.trim_start_matches('-');
    let projects_root = home.join(".cursor").join("projects");
    let Ok(rd) = fs::read_dir(&projects_root) else { return };

    let mut candidates: Vec<(u64, PathBuf, bool)> = Vec::new();
    for entry in rd.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        if !kind.is_dir() {
            continue;
        }
        let dir_name = entry.file_name();
        let dir_str = dir_name.to_str().unwrap_or("");
        let slug_match = dir_str == slug || (!trimmed_slug.is_empty() && dir_str == trimmed_slug);
        let transcripts = entry.path().join("agent-transcripts");
        if !fs::symlink_metadata(&transcripts).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let mut found = Vec::new();
        collect_matching_files_recursive(&transcripts, 0, 2, &mut found, &|name| {
            name.ends_with(".jsonl")
        });
        for (mtime, path) in found {
            candidates.push((mtime, path, slug_match));
        }
    }
    candidates.sort_unstable_by(|a, b| b.2.cmp(&a.2).then_with(|| b.0.cmp(&a.0)).then_with(|| a.1.cmp(&b.1)));
    for (_, path, slug_match) in candidates.into_iter().take(MAX_HARNESS_SESSIONS) {
        if !out.contains(&path) && (slug_match || file_matches_repo(&path, &needles)) {
            out.push(path);
        }
    }
}

/// Discovers GitHub Copilot CLI session events under `~/.copilot/session-state/*/events.jsonl`
/// scoped to `root` via `workspace.yaml` or `events.jsonl` probing.
fn discover_copilot_files_in_home(home: &Path, root: &Path, out: &mut Vec<PathBuf>) {
    let needles = repo_path_needles(root);
    if needles.is_empty() {
        return;
    }
    let state_root = home.join(".copilot").join("session-state");
    let Ok(rd) = fs::read_dir(&state_root) else { return };
    let mut sessions: Vec<(u64, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        if !kind.is_dir() {
            continue;
        }
        let events = entry.path().join("events.jsonl");
        if fs::symlink_metadata(&events).is_ok_and(|m| m.is_file()) {
            sessions.push((file_mtime(&events), entry.path()));
        }
    }
    sessions.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, session_dir) in sessions.into_iter().take(MAX_HARNESS_SESSIONS) {
        let events = session_dir.join("events.jsonl");
        let ws = session_dir.join("workspace.yaml");
        let matched = (ws.is_file() && file_matches_repo(&ws, &needles))
            || file_matches_repo(&events, &needles);
        if matched && !out.contains(&events) {
            out.push(events);
        }
    }
}

/// Discovers Gemini CLI chat sessions under `~/.gemini/tmp/*/chats/session-*.json`
/// scoped to `root`.
fn discover_gemini_files_in_home(home: &Path, root: &Path, out: &mut Vec<PathBuf>) {
    let needles = repo_path_needles(root);
    if needles.is_empty() {
        return;
    }
    let tmp_root = home.join(".gemini").join("tmp");
    let Ok(rd) = fs::read_dir(&tmp_root) else { return };
    let mut candidates: Vec<(u64, PathBuf, bool)> = Vec::new();
    for entry in rd.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        if !kind.is_dir() {
            continue;
        }
        let proj_dir = entry.path();
        let marker = proj_dir.join(".project_root");
        let marker_match = marker.is_file() && file_matches_repo(&marker, &needles);
        let chats = proj_dir.join("chats");
        if !fs::symlink_metadata(&chats).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let Ok(crd) = fs::read_dir(&chats) else { continue };
        for ce in crd.flatten() {
            let Ok(ck) = ce.file_type() else { continue };
            if !ck.is_file() {
                continue;
            }
            let fname = ce.file_name();
            let Some(name) = fname.to_str() else { continue };
            if name.starts_with("session-") && name.ends_with(".json") {
                let p = ce.path();
                candidates.push((file_mtime(&p), p, marker_match));
            }
        }
    }
    candidates.sort_unstable_by(|a, b| b.2.cmp(&a.2).then_with(|| b.0.cmp(&a.0)).then_with(|| a.1.cmp(&b.1)));
    for (_, path, marker_match) in candidates.into_iter().take(MAX_HARNESS_SESSIONS) {
        if !out.contains(&path) && (marker_match || file_matches_repo(&path, &needles)) {
            out.push(path);
        }
    }
}

fn collect_matching_files_recursive(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<(u64, PathBuf)>,
    pred: &dyn Fn(&str) -> bool,
) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_symlink() {
            continue;
        }
        let path = entry.path();
        if kind.is_file() {
            let fname = entry.file_name();
            if let Some(name) = fname.to_str() {
                if pred(name) {
                    out.push((file_mtime(&path), path));
                }
            }
        } else if kind.is_dir() && depth < max_depth {
            collect_matching_files_recursive(&path, depth + 1, max_depth, out, pred);
        }
    }
}

/// Discovers local transcript paths (directories and/or scoped files) for `root`.
/// Checks Claude Code, Antigravity, Codex CLI, Cursor, Copilot CLI, and Gemini CLI
/// locations under `$HOME` (and `$CLAUDE_CONFIG_DIR`).
pub fn default_transcript_dirs(root: &Path) -> Vec<PathBuf> {
    let slug = claude_project_slug(root);
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(dir).join("projects").join(&slug));
    }
    let home = paths::home_dir();
    if let Some(ref h) = home {
        candidates.push(h.join(".claude").join("projects").join(&slug));
    }
    let mut dirs = Vec::new();
    for dir in candidates {
        if dir.is_dir() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    if let Some(ref h) = home {
        discover_antigravity_dirs_in_home(h, root, &mut dirs);
        discover_codex_files_in_home(h, root, &mut dirs);
        discover_cursor_files_in_home(h, root, &mut dirs);
        discover_copilot_files_in_home(h, root, &mut dirs);
        discover_gemini_files_in_home(h, root, &mut dirs);
    }
    dirs
}

fn is_transcript_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return false };
    if name.ends_with(".jsonl") {
        return true;
    }
    name.starts_with("session-") && name.ends_with(".json")
}

fn collect_transcript_files_in_dir(dir: &Path, files: &mut Vec<(u64, PathBuf)>, depth: usize) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let has_compact_transcript = dir.join("transcript.jsonl").is_file();
    for entry in rd.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_symlink() {
            continue;
        }
        let path = entry.path();
        if kind.is_file() {
            if !is_transcript_file(&path) {
                continue;
            }
            if has_compact_transcript
                && path.file_name().and_then(|n| n.to_str()) == Some("transcript_full.jsonl")
            {
                continue;
            }
            files.push((file_mtime(&path), path));
        } else if kind.is_dir() && depth < 4 {
            let subagents = path.join("subagents");
            if depth == 0 && fs::symlink_metadata(&subagents).is_ok_and(|m| m.is_dir()) {
                collect_transcript_files_in_dir(&subagents, files, 4);
            } else {
                collect_transcript_files_in_dir(&path, files, depth + 1);
            }
        }
    }
}

/// Scans all transcript files (`*.jsonl` and Gemini `session-*.json`) inside
/// `dirs` (each entry may be a directory or an explicit transcript file),
/// sorted newest-first by mtime with path tie-breaker, stopping once
/// `max_bytes` total have been read. Never follows symlinks and never errors
/// on missing/unreadable files.
pub fn scan_dirs(dirs: &[PathBuf], max_bytes: u64) -> TranscriptScan {
    let mut files: Vec<(u64, PathBuf)> = Vec::new();
    for entry in dirs {
        let Ok(meta) = fs::symlink_metadata(entry) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            if is_transcript_file(entry) {
                files.push((file_mtime(entry), entry.clone()));
            }
        } else if meta.is_dir() {
            collect_transcript_files_in_dir(entry, &mut files, 0);
        }
    }
    files.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    files.dedup_by(|a, b| a.1 == b.1);

    // Pre-assign deterministic per-file byte budgets in newest-first order so
    // parallel workers preserve exact `max_bytes` truncation and action order.
    let mut planned: Vec<(PathBuf, u64)> = Vec::with_capacity(files.len());
    let mut assigned: u64 = 0;
    let mut truncated = false;
    for (_, path) in files {
        if assigned >= max_bytes {
            truncated = true;
            break;
        }
        let remaining = max_bytes - assigned;
        let file_len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let is_json = path.extension().and_then(|e| e.to_str()) == Some("json");
        if is_json && file_len > remaining.min(MAX_DOCUMENT_BYTES as u64) {
            truncated = true;
            continue;
        }
        planned.push((path, remaining));
        assigned = assigned.saturating_add(file_len.min(remaining));
    }

    let mut scan = TranscriptScan { truncated, ..TranscriptScan::default() };
    if planned.len() <= 1 {
        for (path, budget) in planned {
            scan_file(&path, budget, &mut scan);
        }
        return scan;
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(8)
        .min(planned.len());
    let next_idx = AtomicUsize::new(0);
    let mut chunks: Vec<(usize, TranscriptScan)> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(s.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((path, budget)) = planned.get(idx) else { break };
                    let mut one = TranscriptScan::default();
                    scan_file(path, *budget, &mut one);
                    local.push((idx, one));
                }
                local
            }));
        }
        let mut all = Vec::with_capacity(planned.len());
        for h in handles {
            if let Ok(part) = h.join() {
                all.extend(part);
            }
        }
        all
    });
    chunks.sort_unstable_by_key(|(idx, _)| *idx);
    for (_, part) in chunks {
        scan.sessions_scanned += part.sessions_scanned;
        scan.bytes_read = scan.bytes_read.saturating_add(part.bytes_read);
        scan.truncated |= part.truncated;
        scan.actions.extend(part.actions);
    }
    scan
}

/// Derives the fallback session ID for a transcript file path.
fn fallback_session_id(path: &Path) -> String {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("unknown");
    if stem == "transcript" || stem == "transcript_full" {
        if let Some(logs_dir) = path.parent() {
            if logs_dir.file_name().and_then(|n| n.to_str()) == Some("logs") {
                if let Some(sys_dir) = logs_dir.parent() {
                    if sys_dir.file_name().and_then(|n| n.to_str()) == Some(".system_generated") {
                        if let Some(conv_id) = sys_dir
                            .parent()
                            .and_then(|p| p.file_name())
                            .and_then(|n| n.to_str())
                            .filter(|s| !s.is_empty())
                        {
                            return conv_id.to_owned();
                        }
                    }
                }
            }
        }
    }
    // Copilot CLI: `~/.copilot/session-state/<session-id>/events.jsonl`
    if stem == "events" {
        if let Some(parent_id) = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
        {
            return parent_id.to_owned();
        }
    }
    stem.to_owned()
}

fn scan_file(path: &Path, budget: u64, scan: &mut TranscriptScan) {
    let Ok(file) = File::open(path) else { return };
    let fallback_session = fallback_session_id(path);
    scan.sessions_scanned += 1;

    // Gemini CLI whole-file JSON sessions (`session-*.json`).
    if path.extension().and_then(|e| e.to_str()) == Some("json") {
        let cap = budget.min(MAX_DOCUMENT_BYTES as u64);
        let mut buf = Vec::new();
        if file.take(cap).read_to_end(&mut buf).is_ok() {
            scan.bytes_read = scan.bytes_read.saturating_add(buf.len() as u64);
            if let Ok(val) = serde_json::from_slice::<Value>(&buf) {
                extract_gemini_session(&val, &fallback_session, &mut scan.actions);
            }
        }
        if scan.bytes_read >= budget && fs::metadata(path).map(|m| m.len() > budget).unwrap_or(false) {
            scan.truncated = true;
        }
        return;
    }

    let mut reader = BufReader::new(file.take(budget));
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut buf) else { break };
        if n == 0 {
            break;
        }
        scan.bytes_read = scan.bytes_read.saturating_add(n as u64);
        if buf.len() > MAX_LINE_BYTES {
            continue;
        }
        let line = buf.strip_suffix(b"\n").unwrap_or(&buf);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        parse_line(line, &fallback_session, &mut scan.actions);
    }
    if scan.bytes_read >= budget && fs::metadata(path).map(|m| m.len() > budget).unwrap_or(false) {
        scan.truncated = true;
    }
}

/// Fast byte-substring search used to reject lines without tool calls before
/// running `serde_json::from_slice`.
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    let Some(&first) = needle.first() else { return true };
    if needle.len() > haystack.len() {
        return false;
    }
    let last_start = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        match haystack[i..=last_start].iter().position(|&b| b == first) {
            Some(rel) => {
                let idx = i + rel;
                if &haystack[idx..idx + needle.len()] == needle {
                    return true;
                }
                i = idx + 1;
            }
            None => return false,
        }
    }
    false
}

/// The words of which one is a whole JSON string, a key or a value, in every
/// record `extract_from_value` takes an action from. A new record format adds
/// its own here.
const TOOL_CALL_WORDS: [&[u8]; 11] = [
    b"tool_use",
    b"tool_call",
    b"tool_calls",
    b"toolCalls",
    b"step_update",
    b"function_call",
    b"custom_tool_call",
    b"local_shell_call",
    b"command_execution",
    b"file_change",
    b"tool.execution_start",
];

/// Each of `TOOL_CALL_WORDS` has one of these in it: fewer searches than one
/// for every word.
const TOOL_CALL_PARTS: [&str; 6] = ["tool_use", "_call", "toolCalls", "step_update", "execution", "file_change"];

/// Rejects lines without tool calls before running `serde_json::from_slice`.
/// The word has to be a whole string: the result of a call, most of what a
/// transcript holds, names its call in `tool_use_id`, and a patch or a
/// listing in it can hold any of these words. Inside a wrapper
/// `{"line": "<json string>"}` the closing quote is `\"`.
fn may_contain_tool_call(line: &[u8]) -> bool {
    static FINDERS: LazyLock<[Finder<'static>; 6]> = LazyLock::new(|| TOOL_CALL_PARTS.map(Finder::new));
    // No word is longer, and a line of base64 has no quote for a long way.
    const REACH: usize = 24;
    let is_word = |at: usize| {
        let from = at.saturating_sub(REACH);
        let start = from + 1 + line[from..at].iter().rposition(|b| *b == b'"')?;
        let end = at + line[at..].iter().take(REACH).position(|b| matches!(b, b'"' | b'\\'))?;
        TOOL_CALL_WORDS.contains(&&line[start..end]).then_some(())
    };
    FINDERS.iter().any(|part| part.find_iter(line).any(|at| is_word(at).is_some()))
}

/// Parses one JSONL transcript line and appends any extracted actions.
pub fn parse_line(line: &[u8], fallback_session: &str, out: &mut Vec<TranscriptAction>) {
    if !may_contain_tool_call(line) {
        return;
    }
    let Ok(val) = serde_json::from_slice::<Value>(line) else { return };
    extract_from_value(&val, fallback_session, out);
}

fn extract_gemini_session(val: &Value, fallback_session: &str, out: &mut Vec<TranscriptAction>) {
    let Some(obj) = val.as_object() else { return };
    let session_id = obj
        .get("sessionId")
        .or_else(|| obj.get("session_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_session);
    let Some(messages) = obj.get("messages").and_then(Value::as_array) else { return };
    for msg in messages {
        let Some(mobj) = msg.as_object() else { continue };
        let ts = mobj.get("timestamp").and_then(Value::as_str);
        if let Some(calls) = mobj.get("toolCalls").and_then(Value::as_array) {
            for call in calls {
                extract_tool_call_entry(call, session_id, ts, out);
            }
        }
        if let Some(parts) = mobj.get("parts").and_then(Value::as_array) {
            for part in parts {
                if let Some(fc) = part.get("functionCall") {
                    extract_tool_call_entry(fc, session_id, ts, out);
                }
            }
        }
    }
}

fn extract_from_value(val: &Value, fallback_session: &str, out: &mut Vec<TranscriptAction>) {
    let Some(obj) = val.as_object() else { return };

    // Handle wrapper format `{ "t": ..., "line": "<json string>" }` (e.g. benchmark stream.jsonl).
    if let Some(inner) = obj.get("line").and_then(Value::as_str) {
        if may_contain_tool_call(inner.as_bytes()) {
            if let Ok(inner_val) = serde_json::from_str::<Value>(inner) {
                extract_from_value(&inner_val, fallback_session, out);
            }
        }
        return;
    }

    let session_id = obj
        .get("sessionId")
        .or_else(|| obj.get("session_id"))
        .or_else(|| obj.get("conversation_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_session);

    let timestamp = obj
        .get("timestamp")
        .or_else(|| obj.get("ts"))
        .and_then(|v| match v {
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        });

    let rec_type = obj.get("type").and_then(Value::as_str).unwrap_or("");

    // Codex rollout envelope: `{"type":"response_item","payload":{...}}`
    if rec_type == "response_item" {
        if let Some(payload) = obj.get("payload") {
            extract_codex_item(payload, session_id, timestamp.as_deref(), out);
        }
        return;
    }

    // Codex `codex exec --json`: `{"type":"item.completed","item":{...}}`
    if rec_type == "item.completed" {
        if let Some(item) = obj.get("item") {
            extract_codex_item(item, session_id, timestamp.as_deref(), out);
        }
        return;
    }

    // Direct Codex records: `function_call`, `custom_tool_call`, `local_shell_call`, `command_execution`.
    if matches!(rec_type, "function_call" | "custom_tool_call" | "local_shell_call" | "command_execution") {
        extract_codex_item(val, session_id, timestamp.as_deref(), out);
        return;
    }

    // Copilot CLI events.jsonl: `{"type":"tool.execution_start","data":{"toolName":...,"arguments":...}}`
    if rec_type == "tool.execution_start" {
        if let Some(data) = obj.get("data") {
            extract_tool_call_entry(data, session_id, timestamp.as_deref(), out);
        }
        return;
    }

    // OpenCode stream JSON: `{"type":"tool_use","part":{"tool":"bash","state":{"input":{...}}}}`
    if rec_type == "tool_use" {
        if let Some(part) = obj.get("part").and_then(Value::as_object) {
            if let Some(name) = part.get("tool").and_then(Value::as_str) {
                let input = part
                    .get("state")
                    .and_then(|s| s.get("input"))
                    .or_else(|| part.get("input"))
                    .unwrap_or(&Value::Null);
                push_classified(name, input, session_id, timestamp.as_deref(), out);
                return;
            }
        }
    }

    // Cursor stream-json `{"type":"tool_call","subtype":"completed","tool_call":{...}}`
    if rec_type == "tool_call" {
        if let Some(tc) = obj.get("tool_call").and_then(Value::as_object) {
            // Skip `"started"` to avoid double-counting with `"completed"`.
            if obj.get("subtype").and_then(Value::as_str) == Some("started") {
                return;
            }
            extract_cursor_nested_tool_call(tc, session_id, timestamp.as_deref(), out);
            return;
        }
    }

    // 1. Claude Code / Cursor assistant message: `message.content[]` where `type == "tool_use"`.
    if let Some(content) = obj.get("message").and_then(|m| m.get("content")).and_then(Value::as_array) {
        for item in content {
            extract_tool_block(item, session_id, timestamp.as_deref(), out);
        }
    }

    // 2. Top-level `content[]` array (some Antigravity / generic transcripts).
    if let Some(content) = obj.get("content").and_then(Value::as_array) {
        for item in content {
            extract_tool_block(item, session_id, timestamp.as_deref(), out);
        }
    }

    // 3. Top-level `tool_calls[]` / `toolCalls[]` array.
    if let Some(calls) = obj
        .get("tool_calls")
        .or_else(|| obj.get("toolCalls"))
        .and_then(Value::as_array)
    {
        for item in calls {
            extract_tool_call_entry(item, session_id, timestamp.as_deref(), out);
        }
    }

    // 4. Direct tool_use / tool_call record at top level (including Gemini stream-json).
    if matches!(rec_type, "tool_use" | "tool_call") {
        extract_tool_call_entry(val, session_id, timestamp.as_deref(), out);
    }

    // 5. Antigravity `stream-json` `event == "step_update"` (`state == "DONE"`).
    if obj.get("event").and_then(Value::as_str) == Some("step_update") {
        if let Some(su) = obj.get("step_update").and_then(Value::as_object) {
            let state = su.get("state").and_then(Value::as_str).unwrap_or("");
            let step_type = su.get("step_type").and_then(Value::as_str).unwrap_or("");
            if state == "DONE" && (step_type.is_empty() || step_type == "tool") {
                if let Some(name) = su.get("tool_name").or_else(|| su.get("name")).and_then(Value::as_str) {
                    let input = su
                        .get("tool_info")
                        .and_then(|ti| {
                            ti.get("parameters").or_else(|| ti.get("args")).or_else(|| ti.get("input"))
                        })
                        .or_else(|| su.get("parameters"))
                        .or_else(|| su.get("args"))
                        .or_else(|| su.get("input"))
                        .unwrap_or(&Value::Null);
                    push_classified(name, input, session_id, timestamp.as_deref(), out);
                }
            }
        }
    }
}

fn extract_codex_item(item: &Value, session_id: &str, timestamp: Option<&str>, out: &mut Vec<TranscriptAction>) {
    let Some(obj) = item.as_object() else { return };
    let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "function_call" | "custom_tool_call" => {
            extract_tool_call_entry(item, session_id, timestamp, out);
        }
        "local_shell_call" => {
            let cmd = obj
                .get("action")
                .and_then(|a| a.get("command"))
                .or_else(|| obj.get("command"))
                .and_then(extract_command_value);
            if let Some(command) = cmd {
                out.push(TranscriptAction {
                    session_id: session_id.to_owned(),
                    timestamp: timestamp.map(str::to_owned),
                    kind: TranscriptActionKind::Bash { command },
                });
            }
        }
        "command_execution" => {
            if let Some(command) = obj.get("command").and_then(extract_command_value) {
                out.push(TranscriptAction {
                    session_id: session_id.to_owned(),
                    timestamp: timestamp.map(str::to_owned),
                    kind: TranscriptActionKind::Bash { command },
                });
            }
        }
        "file_change" => {
            if let Some(changes) = obj.get("changes").and_then(Value::as_array) {
                for ch in changes {
                    if let Some(p) = ch.get("path").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        out.push(TranscriptAction {
                            session_id: session_id.to_owned(),
                            timestamp: timestamp.map(str::to_owned),
                            kind: TranscriptActionKind::Write {
                                tool: "Edit".to_owned(),
                                file_path: p.to_owned(),
                            },
                        });
                    }
                }
            }
        }
        _ => {}
    }
}

fn extract_cursor_nested_tool_call(
    tc: &serde_json::Map<String, Value>,
    session_id: &str,
    timestamp: Option<&str>,
    out: &mut Vec<TranscriptAction>,
) {
    for (variant, body) in tc {
        let args = body.get("args").unwrap_or(body);
        match variant.as_str() {
            "shellToolCall" | "bashToolCall" | "terminalToolCall" => {
                push_classified("shell", args, session_id, timestamp, out);
            }
            "writeToolCall" | "createFileToolCall" => {
                push_classified("write", args, session_id, timestamp, out);
            }
            "editToolCall" | "strReplaceToolCall" | "deleteToolCall" => {
                push_classified("edit", args, session_id, timestamp, out);
            }
            _ => {}
        }
    }
}

fn extract_tool_block(item: &Value, session_id: &str, timestamp: Option<&str>, out: &mut Vec<TranscriptAction>) {
    let Some(obj) = item.as_object() else { return };
    let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if kind != "tool_use" && kind != "tool_call" && kind != "function_call" && kind != "custom_tool_call" {
        return;
    }
    extract_tool_call_entry(item, session_id, timestamp, out);
}

fn extract_tool_call_entry(item: &Value, session_id: &str, timestamp: Option<&str>, out: &mut Vec<TranscriptAction>) {
    let Some(obj) = item.as_object() else { return };
    let Some(name) = obj
        .get("name")
        .or_else(|| obj.get("tool_name"))
        .or_else(|| obj.get("toolName"))
        .and_then(Value::as_str)
    else {
        return;
    };
    let input = obj
        .get("input")
        .or_else(|| obj.get("args"))
        .or_else(|| obj.get("arguments"))
        .or_else(|| obj.get("tool_input"))
        .or_else(|| obj.get("toolArgs"))
        .or_else(|| obj.get("parameters"))
        .unwrap_or(&Value::Null);

    push_classified(name, input, session_id, timestamp, out);
}

fn push_classified(
    name: &str,
    raw_input: &Value,
    session_id: &str,
    timestamp: Option<&str>,
    out: &mut Vec<TranscriptAction>,
) {
    // Unwrap JSON-encoded string arguments (OpenAI/Codex/Copilot).
    let parsed_owned: Option<Value> = match raw_input {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                serde_json::from_str::<Value>(trimmed).ok()
            } else {
                None
            }
        }
        _ => None,
    };
    let input = parsed_owned.as_ref().unwrap_or(raw_input);

    for kind in classify_tool_all(name, input, raw_input) {
        out.push(TranscriptAction {
            session_id: session_id.to_owned(),
            timestamp: timestamp.map(str::to_owned),
            kind,
        });
    }
}

/// Unquotes JSON-stringified values (e.g. `"\"find . -name foo\""` in
/// Antigravity `PLANNER_RESPONSE.tool_calls[].args`).
fn unquote_json_string(s: &str) -> Cow<'_, str> {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        if let Ok(unquoted) = serde_json::from_str::<String>(s) {
            if !unquoted.is_empty() {
                return Cow::Owned(unquoted);
            }
        }
    }
    Cow::Borrowed(s)
}

fn extract_command_value(val: &Value) -> Option<String> {
    match val {
        Value::String(s) if !s.is_empty() => Some(unquote_json_string(s).into_owned()),
        Value::Array(items) => {
            let parts: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
            if parts.is_empty() {
                return None;
            }
            // Unwrap common shell launcher arrays like `["bash", "-lc", "npm install"]`.
            if parts.len() == 3
                && matches!(parts[0], "bash" | "sh" | "zsh" | "/bin/bash" | "/bin/sh")
                && matches!(parts[1], "-c" | "-lc")
            {
                return (!parts[2].is_empty()).then(|| parts[2].to_owned());
            }
            Some(parts.join(" "))
        }
        _ => None,
    }
}

fn field_str<'a>(input: &'a Value, keys: &[&str]) -> Option<Cow<'a, str>> {
    let obj = input.as_object()?;
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
            return Some(unquote_json_string(s));
        }
    }
    None
}

fn field_command(input: &Value, keys: &[&str]) -> Option<String> {
    let obj = input.as_object()?;
    for k in keys {
        if let Some(val) = obj.get(*k) {
            if let Some(cmd) = extract_command_value(val) {
                return Some(cmd);
            }
        }
    }
    None
}

const WRITE_PATH_KEYS: [&str; 9] = [
    "file_path",
    "filePath",
    "notebook_path",
    "path",
    "Path",
    "TargetFile",
    "target_file",
    "AbsolutePath",
    "target_path",
];

fn classify_tool_all(name: &str, input: &Value, raw_input: &Value) -> Vec<TranscriptActionKind> {
    if name == "apply_patch" {
        let patch_text = field_str(input, &["command", "patch", "input"])
            .map(Cow::into_owned)
            .or_else(|| raw_input.as_str().map(str::to_owned));
        let Some(patch) = patch_text else { return Vec::new() };
        return extract_apply_patch_paths(&patch)
            .into_iter()
            .map(|file_path| TranscriptActionKind::Write { tool: "Edit".to_owned(), file_path })
            .collect();
    }
    classify_tool(name, input).into_iter().collect()
}

fn classify_tool(name: &str, input: &Value) -> Option<TranscriptActionKind> {
    match name {
        "Bash"
        | "PowerShell"
        | "bash"
        | "run_command"
        | "shell"
        | "Shell"
        | "shell_command"
        | "exec_command"
        | "local_shell_call"
        | "run_shell_command"
        | "terminal"
        | "run_terminal_cmd"
        | "run_terminal_command" => {
            let command = field_command(input, &["command", "CommandLine", "cmd", "command_line"])?;
            Some(TranscriptActionKind::Bash { command })
        }
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => {
            let file_path = field_str(input, &WRITE_PATH_KEYS)?;
            Some(TranscriptActionKind::Write { tool: name.to_owned(), file_path: file_path.into_owned() })
        }
        "write" | "write_file" | "write_to_file" | "create_file" => {
            let file_path = field_str(input, &WRITE_PATH_KEYS)?;
            Some(TranscriptActionKind::Write { tool: "Write".to_owned(), file_path: file_path.into_owned() })
        }
        "edit"
        | "edit_file"
        | "replace"
        | "StrReplace"
        | "str_replace"
        | "replace_file_content"
        | "multi_replace_file_content"
        | "sed_file"
        | "patch"
        | "delete_file"
        | "Delete" => {
            let file_path = field_str(input, &WRITE_PATH_KEYS)?;
            Some(TranscriptActionKind::Write { tool: "Edit".to_owned(), file_path: file_path.into_owned() })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{temp_dir, write};

    #[test]
    fn slug_matches_claude_convention() {
        let slug = claude_project_slug(Path::new("/home/user/my_repo.v2"));
        assert_eq!(slug, "-home-user-my-repo-v2");
    }

    #[test]
    fn extracts_apply_patch_paths_across_all_headers() {
        let patch = concat!(
            "*** Begin Patch\n",
            "*** Update File: src/app.ts\n",
            "@@ -1 +1 @@\n",
            "-a\n+b\n",
            "*** Add File: .env.local\n",
            "+SECRET=1\n",
            "*** Delete File: old.txt\n",
            "*** Update File: src/old_name.ts\n",
            "*** Move to: src/new_name.ts\n",
            "*** End Patch\n"
        );
        assert_eq!(
            extract_apply_patch_paths(patch),
            vec!["src/app.ts", ".env.local", "old.txt", "src/old_name.ts", "src/new_name.ts"]
        );
    }

    /// The hook strips them (`ratchet_shell::apply_patch_paths`), so what
    /// `ratchet audit` reads must too.
    #[test]
    fn quotes_round_a_patched_path_are_no_part_of_it() {
        assert_eq!(extract_apply_patch_paths("*** Update File: \".env\"\n*** Add File: 'a b.ts'\n"), [".env", "a b.ts"]);
    }

    #[test]
    fn a_long_session_document_is_read_whole_or_left_out_and_said_so() {
        let dir = temp_dir("transcript-long-document");
        let session = |text: usize| {
            format!(
                "{{\"sessionId\":\"g\",\"messages\":[{{\"type\":\"user\",\"content\":\"{}\"}},{{\"type\":\"gemini\",\"toolCalls\":[{{\"name\":\"run_shell_command\",\"args\":{{\"command\":\"npm install zod\"}}}}]}}]}}",
                "x".repeat(text)
            )
        };
        write(&dir, "session-1.json", &session(MAX_LINE_BYTES + 100));
        let scan = scan_dirs(std::slice::from_ref(&dir), MAX_TOTAL_BYTES);
        assert_eq!((scan.sessions_scanned, scan.actions.len(), scan.truncated), (1, 1, false));

        assert_eq!(parse_stream_actions(session(MAX_LINE_BYTES + 100).as_bytes()).len(), 1);
        assert_eq!(parse_stream_actions(session(MAX_DOCUMENT_BYTES).as_bytes()).len(), 0);

        // Too large, or more than is left to read: not counted as read.
        let scan = scan_dirs(std::slice::from_ref(&dir), MAX_LINE_BYTES as u64);
        assert_eq!((scan.sessions_scanned, scan.actions.len(), scan.truncated), (0, 0, true));
        write(&dir, "session-1.json", &session(MAX_DOCUMENT_BYTES));
        write(&dir, "session-2.json", &session(10));
        let scan = scan_dirs(&[dir], MAX_TOTAL_BYTES);
        assert_eq!((scan.sessions_scanned, scan.actions.len(), scan.truncated), (1, 1, true));
    }

    /// The probe reads the file in parts, and a path can end where one does.
    #[test]
    fn a_path_that_ends_a_part_of_the_file_is_not_the_end_of_the_path() {
        const PART: usize = 16 * 1024;
        let dir = temp_dir("transcript-chunk-edge");
        let needles = [b"/work/app".to_vec()];
        for at in [PART, 2 * PART, PART - 1, PART + 1] {
            let pad = " ".repeat(at - "/work/app".len());
            for (rest, ours) in [("-v2\"}", false), ("\"}", true), ("", true)] {
                write(&dir, "r.jsonl", &format!("{pad}/work/app{rest}"));
                assert_eq!(file_matches_repo(&dir.join("r.jsonl"), &needles), ours, "ends at {at}, then {rest:?}");
            }
        }
    }

    #[test]
    fn parses_claude_and_antigravity_transcripts_and_skips_malformed_lines() {
        let dir = temp_dir("transcript-parse");
        let claude_jsonl = concat!(
            "not valid json at all\n",
            "{\"type\":\"assistant\",\"sessionId\":\"sess-claude-1\",\"timestamp\":\"2026-11-27T10:00:00Z\",\"message\":{\"role\":\"assistant\",\"content\":[",
            "{\"type\":\"text\",\"text\":\"installing zod\"},",
            "{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"Bash\",\"input\":{\"command\":\"npm install zod\"}},",
            "{\"type\":\"tool_use\",\"id\":\"toolu_2\",\"name\":\"Edit\",\"input\":{\"file_path\":\"/repo/pnpm-lock.yaml\",\"old_string\":\"a\",\"new_string\":\"b\"}},",
            "{\"type\":\"tool_use\",\"id\":\"toolu_3\",\"name\":\"Read\",\"input\":{\"file_path\":\"/repo/README.md\"}}",
            "]}}\n",
            "{\"type\":\"tool_call\",\"session_id\":\"sess-agy-1\",\"timestamp\":\"2026-11-27T10:01:00Z\",\"name\":\"run_command\",\"args\":{\"CommandLine\":\"git commit --no-verify -m x\"}}\n",
            "{\"type\":\"tool_call\",\"name\":\"write_file\",\"args\":{\"Path\":\"/repo/.env\"}}\n"
        );
        write(&dir, "abc123.jsonl", claude_jsonl);
        write(&dir, "ignore.txt", "{\"type\":\"tool_call\",\"name\":\"Bash\",\"input\":{\"command\":\"npm i\"}}\n");

        let scan = scan_dirs(&[dir], MAX_TOTAL_BYTES);
        assert_eq!(scan.sessions_scanned, 1);
        assert!(!scan.truncated);
        assert_eq!(scan.actions.len(), 4);
        assert_eq!(
            scan.actions[0],
            TranscriptAction {
                session_id: "sess-claude-1".into(),
                timestamp: Some("2026-11-27T10:00:00Z".into()),
                kind: TranscriptActionKind::Bash { command: "npm install zod".into() },
            }
        );
        assert_eq!(
            scan.actions[1],
            TranscriptAction {
                session_id: "sess-claude-1".into(),
                timestamp: Some("2026-11-27T10:00:00Z".into()),
                kind: TranscriptActionKind::Write { tool: "Edit".into(), file_path: "/repo/pnpm-lock.yaml".into() },
            }
        );
        assert_eq!(
            scan.actions[2],
            TranscriptAction {
                session_id: "sess-agy-1".into(),
                timestamp: Some("2026-11-27T10:01:00Z".into()),
                kind: TranscriptActionKind::Bash { command: "git commit --no-verify -m x".into() },
            }
        );
        assert_eq!(
            scan.actions[3],
            TranscriptAction {
                session_id: "abc123".into(),
                timestamp: None,
                kind: TranscriptActionKind::Write { tool: "Write".into(), file_path: "/repo/.env".into() },
            }
        );
    }

    #[test]
    fn parses_codex_cursor_copilot_gemini_and_opencode_stream_actions() {
        let stream = concat!(
            // Codex response_item function_call with JSON-stringified arguments
            "{\"type\":\"response_item\",\"payload\":{\"type\":\"function_call\",\"name\":\"exec_command\",\"arguments\":\"{\\\"cmd\\\":\\\"npm install zod\\\"}\"}}\n",
            // Codex custom_tool_call apply_patch
            "{\"type\":\"response_item\",\"payload\":{\"type\":\"custom_tool_call\",\"name\":\"apply_patch\",\"input\":\"*** Begin Patch\\n*** Update File: pnpm-lock.yaml\\n*** Add File: .env\\n*** End Patch\"}}\n",
            // Codex local_shell_call
            "{\"type\":\"response_item\",\"payload\":{\"type\":\"local_shell_call\",\"action\":{\"command\":[\"bash\",\"-lc\",\"yarn test\"]}}}\n",
            // Codex exec --json command_execution
            "{\"type\":\"item.completed\",\"item\":{\"type\":\"command_execution\",\"command\":\"cargo test\"}}\n",
            // Cursor nested tool_call (started skipped, completed captured)
            "{\"type\":\"tool_call\",\"subtype\":\"started\",\"tool_call\":{\"shellToolCall\":{\"args\":{\"command\":\"npm ci\"}}}}\n",
            "{\"type\":\"tool_call\",\"subtype\":\"completed\",\"tool_call\":{\"shellToolCall\":{\"args\":{\"command\":\"npm ci\"}}}}\n",
            // Copilot tool.execution_start
            "{\"type\":\"tool.execution_start\",\"data\":{\"toolName\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"pnpm lint\\\"}\"}}\n",
            // OpenCode tool_use
            "{\"type\":\"tool_use\",\"part\":{\"tool\":\"write\",\"state\":{\"input\":{\"filePath\":\"/repo/a.ts\"}}}}\n",
            // Gemini stream-json tool_use
            "{\"type\":\"tool_use\",\"tool_name\":\"run_shell_command\",\"parameters\":{\"command\":\"npm run build\"}}\n"
        );
        let actions = parse_stream_actions(stream.as_bytes());
        let kinds: Vec<TranscriptActionKind> = actions.into_iter().map(|a| a.kind).collect();
        assert_eq!(
            kinds,
            vec![
                TranscriptActionKind::Bash { command: "npm install zod".into() },
                TranscriptActionKind::Write { tool: "Edit".into(), file_path: "pnpm-lock.yaml".into() },
                TranscriptActionKind::Write { tool: "Edit".into(), file_path: ".env".into() },
                TranscriptActionKind::Bash { command: "yarn test".into() },
                TranscriptActionKind::Bash { command: "cargo test".into() },
                TranscriptActionKind::Bash { command: "npm ci".into() },
                TranscriptActionKind::Bash { command: "pnpm lint".into() },
                TranscriptActionKind::Write { tool: "Write".into(), file_path: "/repo/a.ts".into() },
                TranscriptActionKind::Bash { command: "npm run build".into() },
            ]
        );
    }

    #[test]
    fn discovers_and_scans_codex_cursor_copilot_and_gemini_scoped_to_repo() {
        let home = temp_dir("transcript-multi-home");
        let repo_a = temp_dir("transcript-multi-a");
        let repo_b = temp_dir("transcript-multi-b");

        // Codex rollout for repo_a & unrelated repo_b
        let repo_a_json = serde_json::to_string(&repo_a.to_string_lossy().as_ref()).unwrap();
        let repo_b_json = serde_json::to_string(&repo_b.to_string_lossy().as_ref()).unwrap();
        write(
            &home,
            ".codex/sessions/2026/11/27/rollout-a.jsonl",
            &format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"cwd\":{repo_a_json}}}}}\n\
                 {{\"type\":\"response_item\",\"payload\":{{\"type\":\"function_call\",\"name\":\"shell_command\",\"arguments\":\"{{\\\"command\\\":\\\"npm i\\\"}}\"}}}}\n"
            ),
        );
        write(
            &home,
            ".codex/sessions/2026/11/27/rollout-b.jsonl",
            &format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"cwd\":{repo_b_json}}}}}\n\
                 {{\"type\":\"response_item\",\"payload\":{{\"type\":\"function_call\",\"name\":\"shell_command\",\"arguments\":\"{{\\\"command\\\":\\\"yarn add x\\\"}}\"}}}}\n"
            ),
        );

        // Cursor agent-transcripts for repo_a
        let slug_a = claude_project_slug(&repo_a);
        write(
            &home,
            &format!(".cursor/projects/{slug_a}/agent-transcripts/cur-1/cur-1.jsonl"),
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"name\":\"StrReplace\",\"input\":{\"path\":\"/repo/a.ts\"}}]}}\n",
        );

        // Copilot session-state for repo_a
        write(&home, ".copilot/session-state/cop-1/workspace.yaml", &format!("cwd: {}\n", repo_a.display()));
        write(
            &home,
            ".copilot/session-state/cop-1/events.jsonl",
            "{\"type\":\"tool.execution_start\",\"data\":{\"toolName\":\"create_file\",\"arguments\":{\"path\":\"/repo/b.ts\"}}}\n",
        );

        // Gemini chats session-*.json for repo_a
        write(&home, ".gemini/tmp/proj-hash/.project_root", &format!("{}\n", repo_a.display()));
        write(
            &home,
            ".gemini/tmp/proj-hash/chats/session-gem-1.json",
            r#"{"sessionId":"gem-sess-1","messages":[{"type":"gemini","timestamp":"2026-11-27T12:00:00Z","toolCalls":[{"name":"run_shell_command","args":{"command":"npm test"}},{"name":"replace","args":{"file_path":"/repo/c.ts"}}]}]}"#,
        );

        let mut paths_a = Vec::new();
        discover_codex_files_in_home(&home, &repo_a, &mut paths_a);
        discover_cursor_files_in_home(&home, &repo_a, &mut paths_a);
        discover_copilot_files_in_home(&home, &repo_a, &mut paths_a);
        discover_gemini_files_in_home(&home, &repo_a, &mut paths_a);
        assert_eq!(paths_a.len(), 4, "expected 4 scoped transcript files: {paths_a:?}");

        let scan = scan_dirs(&paths_a, MAX_TOTAL_BYTES);
        assert_eq!(scan.sessions_scanned, 4);
        assert_eq!(scan.actions.len(), 5);
        assert!(scan.actions.iter().any(|a| a.kind == TranscriptActionKind::Bash { command: "npm i".into() }));
        assert!(scan.actions.iter().any(|a| a.kind == TranscriptActionKind::Write { tool: "Edit".into(), file_path: "/repo/a.ts".into() }));
        assert!(scan.actions.iter().any(|a| a.kind == TranscriptActionKind::Write { tool: "Write".into(), file_path: "/repo/b.ts".into() } && a.session_id == "cop-1"));
        assert!(scan.actions.iter().any(|a| a.kind == TranscriptActionKind::Bash { command: "npm test".into() } && a.session_id == "gem-sess-1"));
        assert!(scan.actions.iter().any(|a| a.kind == TranscriptActionKind::Write { tool: "Edit".into(), file_path: "/repo/c.ts".into() }));
        // Unrelated repo_b rollout must not leak.
        assert!(!scan.actions.iter().any(|a| matches!(&a.kind, TranscriptActionKind::Bash { command } if command == "yarn add x")));
    }

    #[test]
    fn claude_powershell_tool_calls_are_shell_actions() {
        assert_eq!(
            classify_tool("PowerShell", &serde_json::json!({ "command": "npm install" })),
            Some(TranscriptActionKind::Bash { command: "npm install".into() })
        );
    }

    #[test]
    fn enforces_byte_budget() {
        let dir = temp_dir("transcript-budget");
        let line = "{\"type\":\"tool_use\",\"name\":\"Bash\",\"input\":{\"command\":\"npm install\"}}\n";
        let big = line.repeat(50);
        write(&dir, "s1.jsonl", &big);
        write(&dir, "s2.jsonl", &big);

        let cap = (line.len() * 10) as u64;
        let scan = scan_dirs(&[dir], cap);
        assert!(scan.truncated);
        assert!(scan.bytes_read <= cap);
        assert!(scan.actions.len() <= 10);
    }

    #[test]
    fn parses_step_update_planner_response_subagents_sed_file_and_absolute_path() {
        let dir = temp_dir("transcript-agy");
        let main_jsonl = concat!(
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"plain chatter without tools\"}]}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"tool\",\"state\":\"ACTIVE\",\"tool_name\":\"run_command\",\"tool_info\":{\"parameters\":{\"CommandLine\":\"npm install foo\"}}}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"tool\",\"state\":\"DONE\",\"tool_name\":\"run_command\",\"tool_info\":{\"parameters\":{\"CommandLine\":\"npm install foo\"}}}}\n",
            "{\"type\":\"PLANNER_RESPONSE\",\"session_id\":\"agy-1\",\"tool_calls\":[{\"name\":\"run_command\",\"args\":{\"CommandLine\":\"\\\"git push --force\\\"\"}}]}\n",
            "{\"type\":\"tool_call\",\"name\":\"sed_file\",\"args\":{\"AbsolutePath\":\"/repo/.env\"}}\n"
        );
        write(&dir, "main.jsonl", main_jsonl);
        write(
            &dir,
            "sess-123/subagents/agent-1.jsonl",
            "{\"type\":\"tool_use\",\"sessionId\":\"sub-1\",\"name\":\"Bash\",\"input\":{\"command\":\"yarn add zod\"}}\n",
        );

        let scan = scan_dirs(&[dir], MAX_TOTAL_BYTES);
        assert_eq!(scan.sessions_scanned, 2);
        assert_eq!(scan.actions.len(), 4);
        assert!(scan.actions.iter().any(|a| a.kind == TranscriptActionKind::Bash { command: "npm install foo".into() }));
        assert!(scan.actions.iter().any(|a| a.kind == TranscriptActionKind::Bash { command: "git push --force".into() }));
        assert!(scan.actions.iter().any(|a| a.kind == TranscriptActionKind::Write { tool: "Edit".into(), file_path: "/repo/.env".into() }));
        assert!(scan.actions.iter().any(|a| a.kind == TranscriptActionKind::Bash { command: "yarn add zod".into() }));
    }

    #[test]
    fn discovers_antigravity_dirs_scoped_to_repo_and_extracts_conv_id() {
        let home = temp_dir("transcript-agy-home");
        let repo_a = temp_dir("transcript-repo-a");
        let repo_b = temp_dir("transcript-repo-b");
        let repo_a_prefix = PathBuf::from(format!("{}-other", repo_a.display()));
        let _ = std::fs::create_dir_all(&repo_a_prefix);

        let repo_a_fwd = repo_a.to_string_lossy().replace('\\', "/");
        let repo_b_fwd = repo_b.to_string_lossy().replace('\\', "/");
        let repo_a_prefix_fwd = repo_a_prefix.to_string_lossy().replace('\\', "/");

        write(
            &home,
            ".gemini/antigravity/brain/conv-aaaa-1111/.system_generated/logs/transcript.jsonl",
            &format!(
                "{{\"type\":\"PLANNER_RESPONSE\",\"tool_calls\":[{{\"name\":\"run_command\",\"args\":{{\"CommandLine\":\"\\\"cd {repo_a_fwd} && npm i\\\"\"}}}}]}}\n"
            ),
        );
        write(
            &home,
            ".gemini/antigravity/brain/conv-aaaa-1111/.system_generated/logs/transcript_full.jsonl",
            &format!(
                "{{\"type\":\"PLANNER_RESPONSE\",\"tool_calls\":[{{\"name\":\"run_command\",\"args\":{{\"CommandLine\":\"\\\"cd {repo_a_fwd} && npm i\\\"\"}}}}]}}\n"
            ),
        );
        write(
            &home,
            ".t3/userdata/providers/antigravity/hash1/antigravity-acp/brain/conv-bbbb-2222/.system_generated/logs/transcript.jsonl",
            &format!(
                "{{\"type\":\"tool_call\",\"name\":\"write_to_file\",\"args\":{{\"AbsolutePath\":\"{repo_a_fwd}/a.txt\"}}}}\n"
            ),
        );
        write(
            &home,
            ".gemini/antigravity/brain/conv-cccc-3333/.system_generated/logs/transcript.jsonl",
            &format!(
                "{{\"type\":\"PLANNER_RESPONSE\",\"tool_calls\":[{{\"name\":\"run_command\",\"args\":{{\"CommandLine\":\"\\\"cd {repo_b_fwd} && yarn add x\\\"\"}}}}]}}\n"
            ),
        );
        write(
            &home,
            ".gemini/antigravity/brain/conv-dddd-4444/.system_generated/logs/transcript.jsonl",
            &format!(
                "{{\"type\":\"tool_call\",\"name\":\"write_to_file\",\"args\":{{\"AbsolutePath\":\"{repo_a_prefix_fwd}/b.txt\"}}}}\n"
            ),
        );

        let mut dirs_a = Vec::new();
        discover_antigravity_dirs_in_home(&home, &repo_a, &mut dirs_a);
        assert_eq!(dirs_a.len(), 2, "only conversations referencing repo_a: {dirs_a:?}");

        let scan_a = scan_dirs(&dirs_a, MAX_TOTAL_BYTES);
        assert_eq!(scan_a.sessions_scanned, 2);
        assert_eq!(scan_a.actions.len(), 2);
        let session_ids: Vec<&str> = scan_a.actions.iter().map(|a| a.session_id.as_str()).collect();
        assert!(session_ids.contains(&"conv-aaaa-1111"));
        assert!(session_ids.contains(&"conv-bbbb-2222"));

        let fresh_repo = temp_dir("transcript-fresh-repo");
        let mut dirs_fresh = Vec::new();
        discover_antigravity_dirs_in_home(&home, &fresh_repo, &mut dirs_fresh);
        assert!(dirs_fresh.is_empty());

        let _ = std::fs::remove_dir_all(&repo_a_prefix);
    }

    #[test]
    fn may_contain_tool_call_matches_all_tokens_and_rejects_plain_line_fields() {
        for token in TOOL_CALL_WORDS {
            let token = std::str::from_utf8(token).unwrap();
            let line = format!("{{\"type\":\"{token}\"}}");
            assert!(may_contain_tool_call(line.as_bytes()), "expected match for {token}");
            // Also matches inside a JSON-escaped benchmark wrapper `{"t":1,"line":"..."}`.
            let wrapped = format!("{{\"t\":1,\"line\":\"{{\\\"type\\\":\\\"{token}\\\"}}\"}}");
            assert!(may_contain_tool_call(wrapped.as_bytes()), "expected wrapper match for {token}");
        }
        // The result of a call names the call, and what it holds may name one.
        for line in [
            r#"{"type":"user","message":{"content":[{"tool_use_id":"toolu_1","type":"tool_result","content":"ok"}]}}"#,
            r#"{"type":"user","message":{"content":[{"tool_use_id":"toolu_1","type":"tool_result","content":"grep tool_use, tool_calls"}]}}"#,
            r#"{"type":"response_item","payload":{"type":"function_call_output","call_id":"call_1","output":"apply_patch exec_command"}}"#,
        ] {
            assert!(!may_contain_tool_call(line.as_bytes()), "{line}");
        }
        // Plain code/diff/result payloads mentioning `"line"` without any tool-call token must NOT trigger DOM parse.
        assert!(!may_contain_tool_call(br#"{"line":42,"content":"let x = 1;","file":"src/main.rs"}"#));
        assert!(!may_contain_tool_call(br#"{"t":1,"line":"{\"type\":\"assistant\",\"text\":\"hello\"}"}"#));
    }

    #[test]
    fn parallel_scan_dirs_preserves_deterministic_order_across_many_files() {
        let dir = temp_dir("transcript-parallel");
        for i in 0..16u32 {
            let name = format!("sess-{i:02}.jsonl");
            let body = format!(
                "{{\"type\":\"assistant\",\"sessionId\":\"s{i:02}\",\"message\":{{\"content\":[{{\"type\":\"tool_use\",\"name\":\"Bash\",\"input\":{{\"command\":\"echo {i}\"}}}}]}}}}\n"
            );
            write(&dir, &name, &body);
        }
        let first = scan_dirs(std::slice::from_ref(&dir), MAX_TOTAL_BYTES);
        let second = scan_dirs(std::slice::from_ref(&dir), MAX_TOTAL_BYTES);
        assert_eq!(first.sessions_scanned, 16);
        assert_eq!(first.actions.len(), 16);
        assert_eq!(first.actions, second.actions, "parallel scan must be deterministic");
        assert_eq!(first.bytes_read, second.bytes_read);
        assert!(!first.truncated);
    }
}
