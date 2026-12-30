//! Antigravity CLI (`agy`) indexer.
//!
//! Sessions live under `$ANTIGRAVITY_CLI_DIR` or `~/.gemini/antigravity-cli/`:
//! - `conversation_summaries.db` (SQLite WAL): session metadata (`title`, `workspace_uris`,
//!   `last_modified_time`, `parent_conversation_id`, `non_top_level`, `spawner_conversation_id`).
//! - `brain/<uuid>/.system_generated/logs/transcript_full.jsonl` (falling back to
//!   `transcript.jsonl`): append-only JSONL steps (`USER_INPUT`, `PLANNER_RESPONSE` with
//!   `content`, `tool_calls`, `model`, `input_tokens`, `output_tokens`, `cache_read_tokens`;
//!   `GENERIC` tool results with `content`, `exit_code`, `error`; `ERROR_MESSAGE`).
//! - `brain/<parent>/.system_generated/subagents/<child>.json`: fallback subagent parent +
//!   workspace metadata if the summary DB has not yet flushed.
//!
//! Top-level threads use `<uuid>` as `external_id`; subagent threads use
//! `<parent_uuid>/subagents/<child_uuid>` so `SUBAGENT_PARENTS_SQL` folds subagent token
//! spend, file edits, and recurring errors into the parent session automatically.

use super::claude::cap_tool_text;
use super::common::{
    begin_file, count_file, count_line, count_malformed, count_skipped, parse_rfc3339,
    truncate_title,
};
use super::{
    file_change_state, open_external_readonly_mode, set_file_state, source_id, upsert_thread,
    IndexReport, MsgUsage, ParsedMessage, ParsedThread,
};
use crate::cleanup;
use anyhow::{Context, Result};
use rusqlite::Connection;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const KIND: &str = "antigravity";

/// Record types in `transcript*.jsonl` skipped on purpose (parse canary).
const SKIPPED_TYPES: &[&str] = &["SYSTEM_MESSAGE", "CHECKPOINT"];

/// `$ANTIGRAVITY_CLI_DIR` or `~/.gemini/antigravity-cli`, or None if HOME is unset.
pub fn cli_root() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("ANTIGRAVITY_CLI_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    dirs::home_dir().map(|h| h.join(".gemini").join("antigravity-cli"))
}

/// `~/.gemini/antigravity-cli/brain` (per-conversation directories holding transcripts).
pub fn brain_root() -> Option<PathBuf> {
    cli_root().map(|r| r.join("brain"))
}

/// `~/.gemini/antigravity-cli/conversation_summaries.db`.
pub fn summaries_db_path() -> Option<PathBuf> {
    cli_root().map(|r| r.join("conversation_summaries.db"))
}

/// Scan the default Antigravity CLI store, indexing every changed conversation transcript.
pub fn scan(conn: &mut Connection, tick: &mut dyn FnMut()) -> Result<IndexReport> {
    match cli_root() {
        Some(root) => scan_root(conn, &root, tick),
        None => Ok(IndexReport::default()),
    }
}

#[derive(Debug, Default, Clone)]
struct SummaryMeta {
    title: Option<String>,
    project_path: Option<String>,
    updated_at: Option<i64>,
    is_subagent: bool,
    parent_id: Option<String>,
}

/// Scan an Antigravity CLI data directory (`brain/` + optional `conversation_summaries.db`).
pub fn scan_root(
    conn: &mut Connection,
    root: &Path,
    tick: &mut dyn FnMut(),
) -> Result<IndexReport> {
    let mut report = IndexReport::default();
    let brain = root.join("brain");
    if !brain.is_dir() {
        return Ok(report);
    }
    let sid = source_id(conn, KIND)?;

    let mut metas = load_summaries(&root.join("conversation_summaries.db"));
    merge_subagent_descriptors(&brain, &mut metas);

    let mut conv_dirs: Vec<(String, PathBuf)> = fs::read_dir(&brain)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if !path.is_dir() {
                return None;
            }
            let id = entry.file_name().to_str()?.to_string();
            if id.starts_with('.') {
                return None;
            }
            Some((id, path))
        })
        .collect();
    conv_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (conv_id, dir) in conv_dirs {
        let Some(transcript) = pick_transcript(&dir) else {
            continue;
        };
        tick();
        let meta = metas.get(&conv_id);
        report.record_at(
            &transcript,
            index_conversation(conn, sid, &conv_id, &transcript, meta),
        );
    }
    Ok(report)
}

/// Prefer `transcript_full.jsonl` (untruncated assistant text and tool error tails),
/// falling back to compact `transcript.jsonl`.
fn pick_transcript(conv_dir: &Path) -> Option<PathBuf> {
    let logs = conv_dir.join(".system_generated").join("logs");
    let full = logs.join("transcript_full.jsonl");
    if full.is_file() && fs::metadata(&full).map(|m| m.len() > 0).unwrap_or(false) {
        return Some(full);
    }
    let compact = logs.join("transcript.jsonl");
    if compact.is_file() {
        return Some(compact);
    }
    None
}

/// Read conversation metadata from `conversation_summaries.db` if present. Best-effort: a
/// missing or unreadable summary DB falls back to transcript-only metadata.
fn load_summaries(db_path: &Path) -> HashMap<String, SummaryMeta> {
    let mut out = HashMap::new();
    if !db_path.is_file() {
        return out;
    }
    let Ok((ro, _wal_blind)) = open_external_readonly_mode(db_path) else {
        return out;
    };
    let Ok(mut stmt) = ro.prepare(
        "SELECT conversation_id, title, workspace_uris, last_modified_time,
                parent_conversation_id, non_top_level, spawner_conversation_id
         FROM conversation_summaries",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<i64>>(5)?,
            r.get::<_, Option<String>>(6)?,
        ))
    }) else {
        return out;
    };
    for row in rows.flatten() {
        let (id, title, uris, modified, parent, non_top_level, spawner) = row;
        let title = title
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let project_path = uris.as_deref().and_then(first_workspace_path);
        let updated_at = modified.as_deref().and_then(parse_timestamp_loose);
        let parent_id = parent
            .filter(|s| !s.trim().is_empty())
            .or_else(|| spawner.filter(|s| !s.trim().is_empty()));
        let is_subagent = non_top_level.unwrap_or(0) != 0 || parent_id.is_some();
        out.insert(
            id,
            SummaryMeta {
                title,
                project_path,
                updated_at,
                is_subagent,
                parent_id,
            },
        );
    }
    out
}

/// Fill in subagent parent/workspace metadata from `brain/<parent>/.system_generated/subagents/<child>.json`
/// when `conversation_summaries.db` is missing or behind.
fn merge_subagent_descriptors(brain: &Path, metas: &mut HashMap<String, SummaryMeta>) {
    let Ok(parents) = fs::read_dir(brain) else {
        return;
    };
    for entry in parents.flatten() {
        let parent_dir = entry.path();
        if !parent_dir.is_dir() {
            continue;
        }
        let Some(parent_id) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let sub_dir = parent_dir.join(".system_generated").join("subagents");
        let Ok(children) = fs::read_dir(&sub_dir) else {
            continue;
        };
        for child in children.flatten() {
            let path = child.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            let Some(child_id) = v
                .get("conversationId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let ws = v
                .get("workspaceUris")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter()
                        .find_map(|u| u.as_str().and_then(file_uri_to_path))
                });
            let entry = metas.entry(child_id.to_string()).or_default();
            entry.is_subagent = true;
            if entry.parent_id.is_none() {
                entry.parent_id = Some(parent_id.clone());
            }
            if entry.project_path.is_none() {
                entry.project_path = ws;
            }
        }
    }
}

/// Extract the first local filesystem path from `workspace_uris` JSON array.
fn first_workspace_path(raw: &str) -> Option<String> {
    let arr: Vec<String> = serde_json::from_str(raw).ok()?;
    arr.iter().find_map(|uri| file_uri_to_path(uri))
}

/// Convert a `file:///...` URI (or raw path) into a local path string.
fn file_uri_to_path(uri: &str) -> Option<String> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return None;
    }
    let body = trimmed
        .strip_prefix("file://localhost")
        .or_else(|| trimmed.strip_prefix("file://"))
        .unwrap_or(trimmed);
    let decoded = percent_decode(body);
    // Windows file URIs look like `/C:/Users/...`: strip the leading `/` before a drive.
    let bytes = decoded.as_bytes();
    let normalized = if bytes.len() >= 3
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':'
    {
        &decoded[1..]
    } else {
        decoded.as_str()
    };
    let normalized = normalized.trim_end_matches('/');
    if normalized.is_empty() {
        Some("/".to_string())
    } else {
        Some(normalized.to_string())
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse RFC3339 or SQLite datetime (`2026-12-30 06:40:58.686601+00:00`) into epoch seconds.
fn parse_timestamp_loose(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(ts) = parse_rfc3339(s) {
        return Some(ts);
    }
    // SQLite / Go datetime with space between date and time: replace first space with 'T'.
    let normalized = s.replacen(' ', "T", 1);
    parse_rfc3339(&normalized)
}

fn external_id_for(conv_id: &str, meta: Option<&SummaryMeta>) -> (String, bool) {
    if let Some(m) = meta {
        if m.is_subagent {
            if let Some(parent) = m.parent_id.as_deref().filter(|p| !p.is_empty()) {
                return (format!("{parent}/subagents/{conv_id}"), true);
            }
            return (conv_id.to_string(), true);
        }
    }
    (conv_id.to_string(), false)
}

fn index_conversation(
    conn: &mut Connection,
    sid: i64,
    conv_id: &str,
    transcript: &Path,
    meta: Option<&SummaryMeta>,
) -> Result<Option<usize>> {
    let (unchanged, mtime, size) = file_change_state(conn, transcript)?;
    if unchanged {
        return Ok(None);
    }

    let (external_id, is_subagent) = external_id_for(conv_id, meta);
    let path_str = transcript.to_string_lossy();

    if cleanup::is_tombstoned(conn, sid, &external_id)? {
        set_file_state(conn, &path_str, KIND, mtime, size)?;
        return Ok(Some(0));
    }

    let thread = parse_transcript(transcript, &external_id, is_subagent, meta)
        .with_context(|| format!("parsing {path_str}"))?;
    let n = match thread {
        Some(t) => upsert_thread(conn, sid, &t)?,
        None => 0,
    };
    set_file_state(conn, &path_str, KIND, mtime, size)?;
    Ok(Some(n))
}

fn parse_transcript(
    path: &Path,
    external_id: &str,
    is_subagent: bool,
    meta: Option<&SummaryMeta>,
) -> Result<Option<ParsedThread>> {
    let content = fs::read_to_string(path)?;
    let file = begin_file();
    let mut thread = ParsedThread {
        external_id: external_id.to_string(),
        title: meta.and_then(|m| m.title.clone()),
        project_path: meta.and_then(|m| m.project_path.clone()),
        is_subagent,
        ..Default::default()
    };
    let mut user_texts: Vec<String> = Vec::new();
    let mut min_ts: Option<i64> = None;
    let mut max_ts: Option<i64> = None;

    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(line) else {
            count_malformed();
            continue;
        };
        count_line();
        let ts = obj
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp_loose);
        if let Some(t) = ts {
            min_ts = Some(min_ts.map_or(t, |m: i64| m.min(t)));
            max_ts = Some(max_ts.map_or(t, |m: i64| m.max(t)));
        }

        match obj.get("type").and_then(Value::as_str) {
            Some("USER_INPUT") => {
                if let Some(text) = non_empty_str(obj.get("content")) {
                    user_texts.push(text.clone());
                    thread.messages.push(ParsedMessage {
                        role: "user".into(),
                        text,
                        tool_name: None,
                        ts,
                    });
                }
            }
            Some("PLANNER_RESPONSE") => {
                let mut first_idx: Option<usize> = None;
                if let Some(text) = non_empty_str(obj.get("content")) {
                    first_idx = Some(thread.messages.len());
                    thread.messages.push(ParsedMessage {
                        role: "assistant".into(),
                        text,
                        tool_name: None,
                        ts,
                    });
                }
                if let Some(calls) = obj.get("tool_calls").and_then(Value::as_array) {
                    for tc in calls {
                        let Some(name) = tc.get("name").and_then(Value::as_str) else {
                            continue;
                        };
                        let args_json = tc
                            .get("args")
                            .map(|a| serde_json::to_string(a).unwrap_or_default())
                            .unwrap_or_else(|| "{}".to_string());
                        let text = cap_tool_text(&format!("{name}: {args_json}"));
                        if first_idx.is_none() {
                            first_idx = Some(thread.messages.len());
                        }
                        thread.messages.push(ParsedMessage {
                            role: "assistant".into(),
                            text,
                            tool_name: Some(name.to_string()),
                            ts,
                        });
                    }
                }
                if let Some(err) = non_empty_str(obj.get("error")) {
                    thread.messages.push(ParsedMessage {
                        role: "tool".into(),
                        text: cap_tool_text(&err),
                        tool_name: None,
                        ts,
                    });
                }
                if let Some(u) = planner_usage(&obj) {
                    thread.attach_usage(first_idx, u);
                }
            }
            Some("GENERIC") => {
                let text = generic_output_text(&obj);
                if !text.is_empty() {
                    thread.messages.push(ParsedMessage {
                        role: "tool".into(),
                        text: cap_tool_text(&text),
                        tool_name: None,
                        ts,
                    });
                }
            }
            Some("ERROR_MESSAGE") => {
                let text =
                    non_empty_str(obj.get("error")).or_else(|| non_empty_str(obj.get("content")));
                if let Some(text) = text {
                    thread.messages.push(ParsedMessage {
                        role: "tool".into(),
                        text: cap_tool_text(&text),
                        tool_name: None,
                        ts,
                    });
                }
            }
            other => {
                count_skipped("type:", other, SKIPPED_TYPES);
            }
        }
    }

    count_file(file, thread.messages.len());
    if thread.messages.is_empty() {
        return Ok(None);
    }

    if crate::agent::is_app_cli_session(
        thread.project_path.as_deref(),
        user_texts.iter().map(String::as_str),
    ) {
        return Ok(None);
    }

    thread.created_at = min_ts;
    thread.updated_at = max_ts.or_else(|| meta.and_then(|m| m.updated_at));
    if thread.title.is_none() {
        thread.title = user_texts.first().map(|s| truncate_title(s));
    }
    Ok(Some(thread))
}

fn non_empty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn generic_output_text(obj: &Value) -> String {
    let content = non_empty_str(obj.get("content"));
    let error = non_empty_str(obj.get("error"));
    let exit_code = obj.get("exit_code").and_then(Value::as_i64);
    let mut parts = Vec::new();
    if let Some(c) = content {
        parts.push(c);
    }
    if let Some(e) = error {
        if !parts.iter().any(|p| p == &e) {
            parts.push(e);
        }
    }
    let joined = parts.join("\n");
    if let Some(code) = exit_code {
        if code != 0
            && !joined.is_empty()
            && !joined.contains("exit status")
            && !joined.contains("exited with code")
        {
            return format!("Command exited with code {code}\n{joined}");
        }
    }
    joined
}

/// Token usage for a `PLANNER_RESPONSE`. Observed on live Antigravity transcripts:
/// `input_tokens` is exclusive of `cache_read_tokens` (e.g. input=10659, cache_read=88530).
fn planner_usage(obj: &Value) -> Option<MsgUsage> {
    let model = obj
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let input = obj
        .get("input_tokens")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    let output = obj
        .get("output_tokens")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    let cache_read = obj
        .get("cache_read_tokens")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    if input + output + cache_read == 0 {
        return None;
    }
    Some(MsgUsage {
        model: model.to_string(),
        input,
        output,
        cache_write: 0,
        cache_read,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::test_support::{TestDir, TestIndex};

    fn make_summaries_db(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT NOT NULL DEFAULT '',
                workspace_uris TEXT NOT NULL DEFAULT '[]',
                last_modified_time DATETIME NOT NULL DEFAULT '',
                parent_conversation_id TEXT NOT NULL DEFAULT '',
                non_top_level NUMERIC NOT NULL DEFAULT 0,
                spawner_conversation_id TEXT NOT NULL DEFAULT ''
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                "parent-1111",
                "Refactor billing webhook",
                r#"["file:///Users/dev/my%20app"]"#,
                "2026-12-30 06:40:58.000+00:00",
                "",
                0,
                ""
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                "child-2222",
                "",
                r#"["file:///Users/dev/my%20app"]"#,
                "2026-12-30 06:41:10.000+00:00",
                "parent-1111",
                1,
                "parent-1111"
            ],
        )
        .unwrap();
    }

    fn write_transcript(root: &Path, id: &str, name: &str, lines: &[&str]) {
        let logs = root
            .join("brain")
            .join(id)
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&logs).unwrap();
        fs::write(logs.join(name), lines.join("\n") + "\n").unwrap();
    }

    #[test]
    fn scans_conversations_subagents_usage_and_file_edits() {
        let mut conn = TestIndex::new("antigravity_basic");
        let td = TestDir::new("antigravity_basic_files");
        let root = td.join("agy");
        fs::create_dir_all(&root).unwrap();
        make_summaries_db(&root.join("conversation_summaries.db"));

        write_transcript(
            &root,
            "parent-1111",
            "transcript_full.jsonl",
            &[
                r#"{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-30T06:40:00Z","content":"Fix the billing webhook retry"}"#,
                r#"{"step_index":1,"type":"PLANNER_RESPONSE","created_at":"2026-12-30T06:40:05Z","model":"gemini-4-neon-high","input_tokens":1000,"cache_read_tokens":5000,"output_tokens":200,"content":"Checking webhook.rs now.","tool_calls":[{"name":"read_file","args":{"Path":"/Users/dev/my app/src/webhook.rs"}},{"name":"run_command","args":{"CommandLine":"cargo test webhook"}}]}"#,
                r#"{"step_index":2,"type":"GENERIC","created_at":"2026-12-30T06:40:06Z","exit_code":101,"content":"test webhook::retry ... FAILED"}"#,
                r#"{"step_index":3,"type":"SYSTEM_MESSAGE","created_at":"2026-12-30T06:40:07Z","content":"internal"}"#,
                r#"{"step_index":4,"type":"INVENTED_FUTURE_TYPE","created_at":"2026-12-30T06:40:08Z","content":"future"}"#,
            ],
        );
        write_transcript(
            &root,
            "child-2222",
            "transcript.jsonl",
            &[
                r#"{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-30T06:41:00Z","content":"Audit webhook tests"}"#,
                r#"{"step_index":1,"type":"PLANNER_RESPONSE","created_at":"2026-12-30T06:41:05Z","model":"gemini-4-neon-high","input_tokens":500,"cache_read_tokens":1000,"output_tokens":100,"content":"Found flaky timer."}"#,
            ],
        );

        let (report, counts) =
            super::super::common::collect_parse_stats(|| scan_root(&mut conn, &root, &mut || {}));
        let report = report.unwrap();
        assert_eq!(report.threads_indexed, 2);
        assert_eq!(report.messages_indexed, 7);
        assert_eq!(
            counts
                .unknown_kinds
                .get("type:INVENTED_FUTURE_TYPE")
                .copied(),
            Some(1)
        );

        let sid = source_id(&conn, KIND).unwrap();
        let (parent_tid, title, project): (i64, String, String) = conn
            .query_row(
                "SELECT id, title, project_path FROM threads WHERE source_id = ?1 AND external_id = 'parent-1111'",
                [sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(title, "Refactor billing webhook");
        assert_eq!(project, "/Users/dev/my app");

        // Subagent links to parent through SUBAGENT_PARENTS_SQL.
        let child_tid: i64 = conn
            .query_row(
                "SELECT id FROM threads WHERE source_id = ?1 AND external_id = 'parent-1111/subagents/child-2222' AND is_subagent = 1",
                [sid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            crate::indexer::parent_session_id(&conn, child_tid).unwrap(),
            parent_tid
        );
        let parents = crate::indexer::subagent_parents(&conn).unwrap();
        assert_eq!(parents.get(&child_tid).copied(), Some(parent_tid));

        // Usage recorded exclusively of cache_read_tokens.
        let (model, inp, out, cache_r): (String, i64, i64, i64) = conn
            .query_row(
                "SELECT model, input_tokens, output_tokens, cache_read_tokens FROM messages WHERE thread_id = ?1 AND model IS NOT NULL",
                [parent_tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(model, "gemini-4-neon-high");
        assert_eq!((inp, out, cache_r), (1000, 200, 5000));

        // file_edits extracted from Antigravity read_file `Path`.
        let edited: Vec<String> = conn
            .prepare("SELECT path FROM file_edits WHERE thread_id = ?1")
            .unwrap()
            .query_map([parent_tid], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            edited.iter().any(|p| p.ends_with("src/webhook.rs")),
            "expected webhook.rs in file_edits, got {edited:?}"
        );

        // Second scan skips unchanged transcripts.
        let report2 = scan_root(&mut conn, &root, &mut || {}).unwrap();
        assert_eq!(report2.threads_indexed, 0);
        assert_eq!(report2.threads_skipped, 2);

        // FTS search round-trip finds indexed Antigravity content.
        let hits = crate::search::search(
            &conn,
            "billing webhook retry",
            &crate::search::SearchFilters::default(),
        )
        .unwrap();
        assert!(!hits.is_empty(), "expected FTS hit for Antigravity thread");
        assert!(hits.iter().all(|h| h.source == KIND));
    }

    #[test]
    fn respects_tombstone_and_caps_large_tool_output() {
        let mut conn = TestIndex::new("antigravity_tombstone_cap");
        let td = TestDir::new("antigravity_tombstone_files");
        let root = td.join("agy");
        let huge = "x".repeat(25_000);
        write_transcript(
            &root,
            "big-1",
            "transcript_full.jsonl",
            &[
                r#"{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-30T06:40:00Z","content":"Run dump"}"#,
                &format!(
                    r#"{{"step_index":1,"type":"GENERIC","created_at":"2026-12-30T06:40:01Z","content":"{huge}"}}"#
                ),
            ],
        );

        let report = scan_root(&mut conn, &root, &mut || {}).unwrap();
        assert_eq!(report.threads_indexed, 1);

        let sid = source_id(&conn, KIND).unwrap();
        let (tid, tool_text): (i64, String) = conn
            .query_row(
                "SELECT m.thread_id, m.text FROM messages m JOIN threads t ON t.id = m.thread_id WHERE t.source_id = ?1 AND m.role = 'tool'",
                [sid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(tool_text.len() < 20_000, "tool output should be capped");

        // Deleting writes a tombstone; touching transcript must not resurrect it.
        crate::cleanup::delete_threads(&mut conn, &[tid]).unwrap();
        let tpath = root.join("brain/big-1/.system_generated/logs/transcript_full.jsonl");
        let mut raw = fs::read_to_string(&tpath).unwrap();
        raw.push('\n');
        fs::write(&tpath, raw).unwrap();
        scan_root(&mut conn, &root, &mut || {}).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM threads WHERE source_id = ?1",
                [sid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    #[ignore = "reads real ~/.gemini/antigravity-cli history into a temp DB"]
    fn real_antigravity_index() {
        let mut conn = TestIndex::new("real_antigravity");
        let report = scan(&mut conn, &mut || {}).unwrap();
        eprintln!(
            "antigravity: indexed {} threads, {} messages, {} errors",
            report.threads_indexed, report.messages_indexed, report.errors
        );
        assert!(
            report.threads_indexed > 0,
            "expected real Antigravity sessions"
        );
    }
}
