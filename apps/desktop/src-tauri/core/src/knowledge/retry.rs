//! Opt-in extraction retries share the existing daily allowance; errors stay visible until success.

use super::app_config;
use anyhow::Result;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

/// Retry policy is explicit; existing installations keep their previous behavior until enabled.
pub const ENABLED_KEY: &str = "knowledge.auto_retry";

/// Successful user credential saves mark a correction without persisting credential contents.
pub fn record_credential_correction(conn: &Connection, provider: &str) -> Result<()> {
    app_config::put(
        conn,
        &format!("knowledge.credential_revision.{provider}"),
        &uuid::Uuid::new_v4().to_string(),
    )
}

/// File metadata and explicit Keychain-save nonces reveal corrections without exposing keys.
fn source_revision(conn: &Connection, provider: &str) -> Result<String> {
    match crate::secrets::credential_file_revision(provider) {
        Ok(Some(revision)) => Ok(format!("file:{revision}")),
        Err(_) => Ok(String::new()),
        Ok(None) => {
            let revision =
                app_config::get(conn, &format!("knowledge.credential_revision.{provider}"))?
                    .unwrap_or_default();
            crate::secrets::refresh_keychain_cache(provider, &revision);
            Ok(format!("keychain:{revision}"))
        }
    }
}
/// Metadata contains ids, counters and file metadata, never token values or failure payloads.
const PREFIX: &str = "knowledge.retry.thread.";
/// Three retries per UTC day, after one, five and thirty minutes.
const DELAYS: [i64; 3] = [60, 300, 1_800];
const DAY: i64 = 86_400;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    thread_id: i64,
    day: i64,
    retries: usize,
    ready_at: i64,
    pending: bool,
    provider: String,
    blocked_revision: Option<String>,
}

/// Capture only provider and file metadata; this never stores or hashes the credential value.
pub struct AttemptSource {
    provider: String,
    revision: String,
}

impl AttemptSource {
    pub fn capture(conn: &Connection, provider: &str) -> Result<Self> {
        Ok(Self {
            provider: provider.into(),
            revision: source_revision(conn, provider)?,
        })
    }

    /// Read the attempt's key only after capturing its source revision, including live rotations.
    pub fn resolve(conn: &Connection, provider: &str) -> Result<(Self, Option<String>)> {
        let source = Self::capture(conn, provider)?;
        let key = if crate::is_keyless(provider) {
            None
        } else {
            crate::secrets::get_key(provider)?
        };
        Ok((source, key))
    }
}

fn key(id: i64) -> String {
    format!("{PREFIX}{id}")
}

fn save(conn: &Connection, entry: &Entry) -> Result<()> {
    app_config::put(conn, &key(entry.thread_id), &serde_json::to_string(entry)?)
}

fn load(conn: &Connection, id: i64) -> Result<Option<Entry>> {
    app_config::get(conn, &key(id))?
        .map(|json| serde_json::from_str(&json).map_err(Into::into))
        .transpose()
}

fn authentication_error(error: &str) -> bool {
    [
        "401",
        "403",
        "unauthorized",
        "forbidden",
        "authentication",
        "credential",
        "api key",
        "keychain",
    ]
    .iter()
    .any(|part| error.contains(part))
}

fn temporary_error(error: &str) -> bool {
    [
        "timeout",
        "timed out",
        "network",
        "connection",
        "connect error",
        "error sending request",
        "dns",
        "resolve host",
        "429",
        "rate limit",
        "too many requests",
        "500",
        "502",
        "503",
        "504",
        "overloaded",
        "service unavailable",
        "invalid or incomplete json",
        "empty response",
        "unexpected end",
    ]
    .iter()
    .any(|part| error.contains(part))
}

fn next_attempt(now: i64, retries: usize) -> i64 {
    DELAYS
        .get(retries)
        .map_or((now.div_euclid(DAY) + 1) * DAY + DELAYS[0], |delay| {
            now + delay
        })
}

/// Record only retryable errors; credential failures wait for an actual source correction.
pub fn record_failure(conn: &Connection, id: i64, error: &str, now: i64) -> Result<()> {
    record_failure_with_source(conn, id, error, now, None)
}

/// An HTTP auth error belongs to the key used for that attempt, not a file rotated afterward.
pub fn record_failure_with_source(
    conn: &Connection,
    id: i64,
    error: &str,
    now: i64,
    source: Option<&AttemptSource>,
) -> Result<()> {
    if !app_config::get_flag(conn, ENABLED_KEY)? {
        return Ok(());
    }
    let error = error.to_ascii_lowercase();
    let auth = authentication_error(&error);
    if !auth && !temporary_error(&error) {
        // A later permanent error must cancel a schedule created by an earlier timeout.
        return succeeded(conn, id);
    }
    let cfg = super::get_config(conn)?;
    let provider = source
        .map(|s| s.provider.clone())
        .unwrap_or_else(|| cfg.provider.unwrap_or_default());
    let day = now.div_euclid(DAY);
    let retries = load(conn, id)?
        .filter(|entry| entry.day == day)
        .map_or(0, |entry| entry.retries);
    let blocked_revision = if auth {
        Some(match source {
            Some(source) => source.revision.clone(),
            None => source_revision(conn, &provider)?,
        })
    } else {
        None
    };
    save(
        conn,
        &Entry {
            thread_id: id,
            day,
            retries,
            ready_at: next_attempt(now, retries),
            pending: true,
            provider,
            blocked_revision,
        },
    )
}

/// A success stops pending work but keeps today's count so later failures cannot reset the limit.
pub fn succeeded(conn: &Connection, id: i64) -> Result<()> {
    if let Some(mut entry) = load(conn, id)? {
        entry.pending = false;
        save(conn, &entry)?;
    }
    Ok(())
}

fn credential_corrected(entry: &Entry, provider: &str, revision: &str) -> bool {
    entry
        .blocked_revision
        .as_deref()
        .is_none_or(|previous| entry.provider != provider || previous != revision)
}

/// Only recent, still-failed, distillable sessions are eligible; old/manual-only history stays out.
fn due(conn: &Connection, now: i64) -> Result<Vec<Entry>> {
    if !app_config::get_flag(conn, ENABLED_KEY)? {
        return Ok(Vec::new());
    }
    let mut statement =
        conn.prepare("SELECT value FROM app_config WHERE key LIKE 'knowledge.retry.thread.%'")?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let provider = super::get_config(conn)?.provider;
    let mut entries = Vec::new();
    for json in rows {
        let mut entry: Entry = serde_json::from_str(&json)?;
        if !entry.pending || entry.ready_at > now {
            continue;
        }
        if entry.day != now.div_euclid(DAY) {
            entry.day = now.div_euclid(DAY);
            entry.retries = 0;
        }
        if entry.retries >= DELAYS.len() {
            continue;
        }
        let eligible: bool = conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM threads WHERE id=?1 AND knowledge_error IS NOT NULL AND {} AND updated_at>=?2)", super::DISTILLABLE),
            params![entry.thread_id, now-super::AUTO_DISTILL_RECENT_DAYS*DAY], |row| row.get(0),
        )?;
        if !eligible {
            continue;
        }
        if entry.blocked_revision.is_some() {
            // The automatic-selection sentinel is not a provider change or a corrected key.
            let provider = provider.as_deref().unwrap_or(&entry.provider);
            let revision = source_revision(conn, provider)?;
            if !credential_corrected(&entry, provider, &revision) {
                continue;
            }
        }
        entries.push(entry);
    }
    entries.sort_by_key(|entry| (entry.ready_at, entry.thread_id));
    Ok(entries)
}

/// The watcher checks this once per minute, so due retries also resume after a restart or new day.
pub fn has_due(conn: &Connection, now: i64) -> Result<bool> {
    Ok(super::auto_distill_remaining_today(conn, now)? > 0 && !due(conn, now)?.is_empty())
}

/// Reserve retries inside auto_distill_worklist's transaction, before its shared budget is charged.
pub fn take_due(conn: &Connection, limit: i64, now: i64) -> Result<Vec<i64>> {
    let mut ids = Vec::new();
    for mut entry in due(conn, now)?.into_iter().take(limit.max(0) as usize) {
        entry.retries += 1;
        // An interrupted attempt stays failed and reappears after the next bounded delay.
        entry.ready_at = next_attempt(now, entry.retries);
        entry.blocked_revision = None;
        save(conn, &entry)?;
        ids.push(entry.thread_id);
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::test_support::TestIndex;
    use crate::indexer::{self, ParsedMessage, ParsedThread};

    fn fixture() -> (TestIndex, i64, i64) {
        let mut conn = TestIndex::new("retry-policy");
        let source = indexer::source_id(&conn, "claude_code").unwrap();
        indexer::upsert_thread(
            &mut conn,
            source,
            &ParsedThread {
                external_id: "retry-policy".into(),
                messages: (0..4)
                    .map(|i| ParsedMessage {
                        role: "user".into(),
                        text: format!("Message {i}"),
                        ts: Some(1_800_000_000 - 3600),
                        tool_name: None,
                    })
                    .collect(),
                ..Default::default()
            },
        )
        .unwrap();
        let id = conn
            .query_row("SELECT id FROM threads", [], |row| row.get(0))
            .unwrap();
        app_config::put_flag(&conn, ENABLED_KEY, true).unwrap();
        conn.execute(
            "UPDATE threads SET knowledge_error='request timed out',updated_at=?1",
            [1_800_000_000 - 3600],
        )
        .unwrap();
        (conn, id, 1_800_000_000)
    }

    #[test]
    fn retry_delays_and_limit_survive_reloading_and_resume_next_utc_day() {
        let (conn, id, now) = fixture();
        let conn = conn.into_connection();
        let path = std::path::PathBuf::from(conn.path().unwrap());
        let mut at = now;
        for delay in [60, 300, 1800] {
            record_failure(&conn, id, "request timed out", at).unwrap();
            assert!(take_due(&conn, 1, at + delay - 1).unwrap().is_empty());
            assert_eq!(take_due(&conn, 1, at + delay).unwrap(), vec![id]);
            at += delay;
        }
        record_failure(&conn, id, "HTTP 503 service unavailable", at).unwrap();
        assert!(take_due(&conn, 1, (now.div_euclid(DAY) + 1) * DAY - 1)
            .unwrap()
            .is_empty());
        assert_eq!(load(&conn, id).unwrap().unwrap().retries, 3);
        drop(conn);
        let conn = crate::db::open(&path).unwrap();
        assert_eq!(
            take_due(&conn, 1, (now.div_euclid(DAY) + 1) * DAY + 60).unwrap(),
            vec![id]
        );
    }

    #[test]
    fn successful_retry_stops_pending_work_without_resetting_todays_count() {
        let (conn, id, now) = fixture();
        record_failure(&conn, id, "invalid or incomplete JSON", now).unwrap();
        assert_eq!(take_due(&conn, 1, now + 60).unwrap(), vec![id]);
        succeeded(&conn, id).unwrap();
        assert!(take_due(&conn, 1, now + 3600).unwrap().is_empty());
        assert_eq!(load(&conn, id).unwrap().unwrap().retries, 1);
        record_failure(&conn, id, "request timed out", now + 100).unwrap();
        assert!(take_due(&conn, 1, now + 399).unwrap().is_empty());
        assert_eq!(take_due(&conn, 1, now + 400).unwrap(), vec![id]);
    }

    #[test]
    fn a_permanent_failure_stops_an_earlier_temporary_retry_chain() {
        let (conn, id, now) = fixture();
        record_failure(&conn, id, "request timed out", now).unwrap();
        assert_eq!(take_due(&conn, 1, now + 60).unwrap(), vec![id]);
        record_failure(&conn, id, "HTTP 400 invalid model", now + 61).unwrap();
        assert!(
            take_due(&conn, 1, now + 3600).unwrap().is_empty(),
            "a permanent error must stop, not reuse an earlier timeout's schedule"
        );
        assert_eq!(load(&conn, id).unwrap().unwrap().retries, 1);
    }

    #[test]
    fn authentication_waits_for_source_correction_not_a_timer() {
        let entry = Entry {
            thread_id: 1,
            day: 1,
            retries: 0,
            ready_at: 0,
            pending: true,
            provider: "anthropic".into(),
            blocked_revision: Some("same-file".into()),
        };
        assert!(!credential_corrected(&entry, "anthropic", "same-file"));
        assert!(credential_corrected(&entry, "anthropic", "rotated-file"));
        assert!(credential_corrected(&entry, "openai", "same-file"));
        assert!(authentication_error("http 401 unauthorized"));
        assert!(!temporary_error("no such table: facts"));
    }

    #[test]
    fn automatic_provider_selection_does_not_unblock_unchanged_authentication() {
        let (conn, id, now) = fixture();
        let source = AttemptSource::capture(&conn, "review-auto-auth-provider").unwrap();
        record_failure_with_source(&conn, id, "HTTP 401 unauthorized", now, Some(&source)).unwrap();
        assert!(
            !has_due(&conn, now + 120).unwrap(),
            "the automatic selection sentinel is not a credential correction"
        );
    }

    #[test]
    fn a_saved_keychain_correction_wakes_authentication_retries() {
        let (conn, id, now) = fixture();
        let provider = "review-keychain-retry";
        app_config::put(&conn, "knowledge.provider", provider).unwrap();
        let source = AttemptSource::capture(&conn, provider).unwrap();
        record_failure_with_source(&conn, id, "HTTP 401 unauthorized", now, Some(&source)).unwrap();
        assert!(!has_due(&conn, now + 120).unwrap());
        record_credential_correction(&conn, provider).unwrap();
        assert!(
            has_due(&conn, now + 120).unwrap(),
            "an explicitly corrected Keychain key must not remain permanently blocked"
        );
    }

    #[test]
    fn an_auth_error_keeps_the_revision_used_before_an_inflight_rotation() {
        let (conn, id, now) = fixture();
        let source = AttemptSource {
            provider: "anthropic".into(),
            revision: "before-rotation".into(),
        };
        record_failure_with_source(&conn, id, "HTTP 401 unauthorized", now, Some(&source)).unwrap();
        let entry = load(&conn, id).unwrap().unwrap();
        assert_eq!(entry.blocked_revision.as_deref(), Some("before-rotation"));
        assert!(credential_corrected(&entry, "anthropic", "after-rotation"));
    }

    #[test]
    fn concurrent_reservations_cannot_charge_a_retry_twice_or_exceed_the_daily_cap() {
        use std::sync::{Arc, Barrier};
        let (conn, id, now) = fixture();
        record_failure(&conn, id, "request timed out", now).unwrap();
        super::super::set_auto_distill_daily_cap(&conn, 1).unwrap();
        let first = conn.into_connection();
        let path = std::path::PathBuf::from(first.path().unwrap());
        let second = crate::db::open(&path).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let handles = [first, second]
            .into_iter()
            .map(|conn| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    super::super::auto_distill_worklist(&conn, 25, now + 60).unwrap()
                })
            })
            .collect::<Vec<_>>();
        let ids = handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(ids, vec![id]);
        let conn = crate::db::open(&path).unwrap();
        assert_eq!(load(&conn, id).unwrap().unwrap().retries, 1);
        assert_eq!(
            super::super::auto_distill_remaining_today(&conn, now + 60).unwrap(),
            0
        );
    }

    #[test]
    fn old_sessions_and_disabled_policy_do_not_retry() {
        let (conn, id, now) = fixture();
        app_config::put_flag(&conn, ENABLED_KEY, false).unwrap();
        record_failure(&conn, id, "request timed out", now).unwrap();
        assert!(load(&conn, id).unwrap().is_none());
        app_config::put_flag(&conn, ENABLED_KEY, true).unwrap();
        record_failure(&conn, id, "request timed out", now).unwrap();
        conn.execute("UPDATE threads SET updated_at=1", []).unwrap();
        assert!(take_due(&conn, 1, now + 60).unwrap().is_empty());
    }
}
