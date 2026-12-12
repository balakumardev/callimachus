//! API keys default to the OS credential store under service "callimachus".
//! On Unix, an explicit per-user credential-files.json can select an existing private
//! token file per provider; only its absolute path is configured, never the key itself.

use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

const SERVICE: &str = "callimachus";

/// Bound both the path-only configuration and each externally managed token read.
#[cfg(unix)]
const MAX_CREDENTIAL_FILE_BYTES: u64 = 16_384;

/// Credential selection belongs to the user, not to an index or its CALLIMACHUS_DB override.
fn credential_files_path() -> PathBuf {
    #[cfg(all(test, unix))]
    if let Some(path) = file_tests::CONFIG.with(|c| c.borrow().clone()) {
        return path;
    }
    crate::db::app_data_dir().join("credential-files.json")
}

/// Read only a bounded, owner-private regular file through a no-follow, nonblocking handle.
#[cfg(unix)]
fn read_private_file(path: &std::path::Path) -> Result<Option<String>> {
    use std::fs::OpenOptions;
    use std::io::{ErrorKind, Read};
    use std::os::unix::fs::OpenOptionsExt;

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => bail!("cannot open private credential file; check its path and permissions"),
    };
    let metadata = file
        .metadata()
        .map_err(|_| anyhow!("cannot inspect credential file"))?;
    // Check the opened object, not a path that could have been swapped before open.
    validate_private_file(&metadata, unsafe { libc::geteuid() })?;
    if metadata.len() > MAX_CREDENTIAL_FILE_BYTES {
        bail!("credential file exceeds the 16 KiB limit");
    }
    let mut bytes = Vec::new();
    file.take(MAX_CREDENTIAL_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("cannot read private credential file"))?;
    if bytes.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
        bail!("credential file exceeds the 16 KiB limit");
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| anyhow!("credential file must contain UTF-8 text"))
}

/// File credentials require Unix owner/mode checks; other platforms retain Keychain defaults.
#[cfg(not(unix))]
fn read_private_file(path: &std::path::Path) -> Result<Option<String>> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => bail!("explicit credential files are supported only on Unix"),
    }
}

/// Reject other owners, shared permissions, devices and pipes before reading any bytes.
#[cfg(unix)]
fn validate_private_file(metadata: &std::fs::Metadata, owner: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        bail!("credential file must be a regular file owned by you with owner-only permissions (0600 or 0400)");
    }
    Ok(())
}

/// An invalid explicit selection fails closed instead of prompting for a different credential.
fn configured_key_file(provider: &str) -> Result<Option<PathBuf>> {
    let Some(config) = read_private_file(&credential_files_path())? else {
        return Ok(None);
    };
    let paths: HashMap<String, PathBuf> = serde_json::from_str(&config).map_err(|_| {
        anyhow!("credential-files.json must map provider names to absolute file paths")
    })?;
    let Some(path) = paths.get(provider) else {
        return Ok(None);
    };
    if !path.is_absolute() {
        bail!("credential-files.json requires an absolute credential-file path");
    }
    Ok(Some(path.clone()))
}

/// Keychain controls must not mutate an external token file or an unused Keychain entry.
fn require_keychain_mode(provider: &str) -> Result<()> {
    if configured_key_file(provider)?.is_some() {
        bail!("this provider uses credential-files.json; manage the existing token file, or remove its mapping before changing a Keychain key");
    }
    Ok(())
}

/// A non-secret revision lets authentication retries wait for an actual token-file correction.
pub fn credential_file_revision(provider: &str) -> Result<Option<String>> {
    let Some(path) = configured_key_file(provider)? else {
        return Ok(None);
    };
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| anyhow!("cannot inspect credential source"))?;
    #[cfg(unix)]
    validate_private_file(&metadata, unsafe { libc::geteuid() })?;
    let modified = metadata
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    // Atomic rotations can preserve length and mtime, but their file identity still changes.
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        format!("{}:{}:{}", metadata.dev(), metadata.ino(), metadata.len())
    };
    #[cfg(not(unix))]
    let identity = metadata.len().to_string();
    Ok(Some(format!("{identity}:{modified}")))
}

/// In-memory cache of resolved keys (provider -> Some(key) | None), so we hit the OS
/// keychain at most ONCE per provider per process. Without this, has_key/pick_synth
/// poll the keychain on every UI query — which on macOS re-prompts for access every
/// time (especially in dev, where each rebuild is a "new" app). Writes keep it in sync.
static CACHE: LazyLock<Mutex<HashMap<String, Option<String>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Each process notices a user correction once, including a save made by another app instance.
static CORRECTIONS: LazyLock<Mutex<HashMap<String, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// An explicit correction permits one fresh Keychain read, never a prompt loop after Deny.
pub(crate) fn refresh_keychain_cache(provider: &str, revision: &str) {
    if revision.is_empty() {
        return;
    }
    if let Ok(mut seen) = CORRECTIONS.lock() {
        if seen
            .get(provider)
            .is_some_and(|previous| previous == revision)
        {
            return;
        }
        if let Ok(mut cache) = CACHE.lock() {
            cache.remove(provider);
        }
        seen.insert(provider.into(), revision.into());
    }
}

fn entry(provider: &str) -> Result<keyring::Entry> {
    keyring::Entry::new(SERVICE, provider).context("opening credential-store entry")
}

/// Store (or replace) the API key for a provider.
pub fn set_key(provider: &str, key: &str) -> Result<()> {
    // External credentials stay managed by their existing owner, never by this control.
    require_keychain_mode(provider)?;
    entry(provider)?.set_password(key).context("writing key")?;
    if let Ok(mut c) = CACHE.lock() {
        c.insert(provider.to_string(), Some(key.to_string()));
    }
    Ok(())
}

/// Fetch a provider's API key; external files rotate live, while Keychain reads stay cached.
pub fn get_key(provider: &str) -> Result<Option<String>> {
    // Re-resolve an explicitly selected file before the Keychain cache on every request.
    if let Some(path) = configured_key_file(provider)? {
        let text = read_private_file(&path)?.ok_or_else(|| {
            anyhow!("configured credential file is missing; Keychain was not used")
        })?;
        let key = text.trim();
        if key.is_empty() || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
            bail!("credential file must contain one nonempty token");
        }
        return Ok(Some(key.to_owned()));
    }
    if let Ok(c) = CACHE.lock() {
        if let Some(cached) = c.get(provider) {
            return Ok(cached.clone());
        }
    }
    let val = match entry(provider)?.get_password() {
        Ok(k) => Some(k),
        Err(keyring::Error::NoEntry) => None,
        // Access denied / cancelled / locked keychain (NOT "no entry"): treat as "no key this
        // session" and CACHE it, so we respect the user's Deny and never re-prompt in a loop.
        // Previously this returned an error without caching, so every has_key re-read the
        // keychain and macOS re-prompted on each click. Restart the app to retry after a deny.
        Err(_) => None,
    };
    if let Ok(mut c) = CACHE.lock() {
        c.insert(provider.to_string(), val.clone());
    }
    Ok(val)
}

/// Remove a provider's API key (no error if it was absent).
pub fn delete_key(provider: &str) -> Result<()> {
    // Disconnecting a Keychain key must not delete or bypass an external credential.
    require_keychain_mode(provider)?;
    let res = match entry(provider)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(anyhow::Error::from(e).context("deleting key")),
    };
    if let Ok(mut c) = CACHE.lock() {
        c.insert(provider.to_string(), None);
    }
    res
}

/// Whether a key exists for a provider (without returning it).
pub fn has_key(provider: &str) -> bool {
    matches!(get_key(provider), Ok(Some(_)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forget_cached(provider: &str) {
        CACHE.lock().unwrap().remove(provider);
    }

    #[test]
    fn a_keychain_correction_refreshes_once_and_preserves_a_cached_deny() {
        let provider = "review-keychain-cached-correction";
        CACHE
            .lock()
            .unwrap()
            .insert(provider.into(), Some("old-test-key".into()));
        refresh_keychain_cache(provider, "correction-one");
        assert!(!CACHE.lock().unwrap().contains_key(provider));
        CACHE.lock().unwrap().insert(provider.into(), None);
        refresh_keychain_cache(provider, "correction-one");
        assert!(
            CACHE.lock().unwrap().contains_key(provider),
            "an unchanged correction must not repeatedly prompt after Deny"
        );
        refresh_keychain_cache(provider, "correction-two");
        assert!(!CACHE.lock().unwrap().contains_key(provider));
    }

    /// Real credential-store roundtrip (writes to the OS keychain). Ignored by
    /// default: `cargo test -- --ignored keychain_roundtrip`
    #[test]
    #[ignore]
    fn keychain_roundtrip() {
        let provider = "callimachus_test_provider";
        set_key(provider, "sk-test-123").unwrap();
        assert_eq!(get_key(provider).unwrap().as_deref(), Some("sk-test-123"));
        assert!(has_key(provider));
        // Read back from the store itself, not the in-memory cache that set_key filled.
        forget_cached(provider);
        assert_eq!(get_key(provider).unwrap().as_deref(), Some("sk-test-123"));
        delete_key(provider).unwrap();
        forget_cached(provider);
        assert_eq!(get_key(provider).unwrap(), None);
    }
}

#[cfg(all(test, unix))]
mod file_tests {
    use super::*;
    use crate::db::test_support::TestDir;
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::{Path, PathBuf};

    thread_local! {
        pub(super) static CONFIG: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    struct Fixture {
        _dir: TestDir,
        config: PathBuf,
        key: PathBuf,
        provider: &'static str,
    }

    fn private_write(path: &Path, bytes: impl AsRef<[u8]>) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    impl Fixture {
        fn new(provider: &'static str) -> Self {
            let dir = TestDir::new(provider);
            let config = dir.with_file_name("credential-files.json");
            let key = dir.with_file_name("router-token");
            private_write(&key, "file-token-one\n");
            private_write(
                &config,
                serde_json::to_vec(&serde_json::json!({provider: key})).unwrap(),
            );
            CONFIG.with(|c| *c.borrow_mut() = Some(config.clone()));
            // A real old-process cache must never override an explicitly selected file.
            CACHE
                .lock()
                .unwrap()
                .insert(provider.into(), Some("cached-keychain-value".into()));
            Self {
                _dir: dir,
                config,
                key,
                provider,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            CONFIG.with(|c| *c.borrow_mut() = None);
            CACHE.lock().unwrap().remove(self.provider);
        }
    }

    #[test]
    fn explicit_file_beats_a_cached_keychain_key_and_follows_atomic_rotation() {
        let f = Fixture::new("file_read_rotation");
        assert_eq!(
            get_key(f.provider).unwrap().as_deref(),
            Some("file-token-one")
        );
        let replacement = f.key.with_extension("new");
        private_write(&replacement, "file-token-two\n");
        fs::rename(replacement, &f.key).unwrap();
        assert_eq!(
            get_key(f.provider).unwrap().as_deref(),
            Some("file-token-two")
        );
        fs::remove_file(&f.config).unwrap();
        assert_eq!(
            get_key(f.provider).unwrap().as_deref(),
            Some("cached-keychain-value")
        );
    }

    #[test]
    fn unconfigured_providers_keep_their_keychain_cache() {
        let f = Fixture::new("file_unconfigured");
        private_write(&f.config, "{}");
        assert_eq!(
            get_key(f.provider).unwrap().as_deref(),
            Some("cached-keychain-value")
        );
    }

    #[test]
    fn missing_invalid_or_oversized_tokens_never_fall_back_or_echo_contents() {
        let f = Fixture::new("file_bad_token");
        for bytes in [
            Vec::new(),
            b" \n\t".to_vec(),
            b"private-sentinel\nsecond-token".to_vec(),
            vec![0xff],
            vec![b'X'; 16_385],
        ] {
            private_write(&f.key, bytes);
            let error =
                get_key(f.provider).expect_err("invalid explicit credentials must fail closed");
            assert!(!format!("{error:#}").contains("private-sentinel"));
            assert!(!has_key(f.provider));
        }
        fs::remove_file(&f.key).unwrap();
        assert!(get_key(f.provider).is_err());
    }

    #[test]
    fn malformed_or_unsafe_config_never_falls_back_or_echoes_contents() {
        let f = Fixture::new("file_bad_config");
        for config in [
            "not-json private-sentinel".to_owned(),
            format!(r#"{{"{}":{{"secret":"private-sentinel"}}}}"#, f.provider),
            format!(r#"{{"{}":"relative-token"}}"#, f.provider),
            "X".repeat(16_385),
        ] {
            private_write(&f.config, config);
            let error =
                get_key(f.provider).expect_err("invalid credential selection must fail closed");
            assert!(!format!("{error:#}").contains("private-sentinel"));
        }
        private_write(&f.config, "{}");
        fs::set_permissions(&f.config, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(get_key(f.provider).is_err());
    }

    #[test]
    fn credential_files_must_be_owner_only_regular_files_not_links_or_pipes() {
        let f = Fixture::new("file_permissions");
        for mode in [0o640, 0o604, 0o666] {
            fs::set_permissions(&f.key, fs::Permissions::from_mode(mode)).unwrap();
            assert!(get_key(f.provider).is_err());
        }
        fs::remove_file(&f.key).unwrap();
        let real = f.key.with_extension("real");
        private_write(&real, "private-token");
        symlink(&real, &f.key).unwrap();
        assert!(get_key(f.provider).is_err());
        fs::remove_file(&f.key).unwrap();
        fs::create_dir(&f.key).unwrap();
        assert!(get_key(f.provider).is_err());
        fs::remove_dir(&f.key).unwrap();
        assert!(std::process::Command::new("mkfifo")
            .arg(&f.key)
            .status()
            .unwrap()
            .success());
        assert!(
            get_key(f.provider).is_err(),
            "a FIFO must fail without blocking"
        );
    }

    #[test]
    fn config_symlinks_are_rejected_even_when_the_target_is_private() {
        let f = Fixture::new("file_config_link");
        let real = f.config.with_extension("real");
        fs::rename(&f.config, &real).unwrap();
        symlink(&real, &f.config).unwrap();
        assert!(get_key(f.provider).is_err());
    }

    #[test]
    fn an_other_owner_is_rejected_without_requiring_a_privileged_test() {
        use std::os::unix::fs::MetadataExt;
        let f = Fixture::new("file_owner");
        let metadata = fs::metadata(&f.key).unwrap();
        assert!(validate_private_file(&metadata, metadata.uid().wrapping_add(1)).is_err());
    }

    #[test]
    fn automatic_synthesis_does_not_switch_providers_when_an_explicit_file_is_missing() {
        let f = Fixture::new("file_provider_fallback");
        private_write(
            &f.config,
            serde_json::to_vec(&serde_json::json!({"anthropic": f.key})).unwrap(),
        );
        fs::remove_file(&f.key).unwrap();
        let previous = CACHE
            .lock()
            .unwrap()
            .insert("openai".into(), Some("other-provider-cached-key".into()));
        let result = crate::resolve_synth(None, None);
        let mut cache = CACHE.lock().unwrap();
        match previous {
            Some(value) => {
                cache.insert("openai".into(), value);
            }
            None => {
                cache.remove("openai");
            }
        }
        drop(cache);
        assert!(
            result.is_err(),
            "an explicit credential error must not send synthesis to another provider"
        );
    }

    #[test]
    fn credential_revision_detects_an_atomic_rotation_with_the_same_length_and_mtime() {
        let f = Fixture::new("file_revision");
        let before = credential_file_revision(f.provider).unwrap();
        let modified = fs::metadata(&f.key).unwrap().modified().unwrap();
        let replacement = f.key.with_extension("new");
        private_write(&replacement, "file-token-two\n");
        fs::File::options()
            .write(true)
            .open(&replacement)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(modified))
            .unwrap();
        fs::rename(&replacement, &f.key).unwrap();
        assert_ne!(
            credential_file_revision(f.provider).unwrap(),
            before,
            "file identity must detect a rotation even when size/timestamp were preserved"
        );
    }

    #[test]
    fn an_auth_retry_wakes_only_after_the_selected_local_token_is_corrected() {
        use crate::{
            db::test_support::TestIndex,
            indexer::{self, ParsedMessage, ParsedThread},
            knowledge,
        };
        let f = Fixture::new("file_auth_retry");
        let mut conn = TestIndex::new("file_auth_retry");
        let now = 1_800_000_000;
        let source = indexer::source_id(&conn, "claude_code").unwrap();
        indexer::upsert_thread(
            &mut conn,
            source,
            &ParsedThread {
                external_id: "file_auth_retry".into(),
                updated_at: Some(now - 3600),
                messages: (0..4)
                    .map(|i| ParsedMessage {
                        role: "user".into(),
                        text: format!("Message {i}"),
                        tool_name: None,
                        ts: Some(now - 3600),
                    })
                    .collect(),
                ..Default::default()
            },
        )
        .unwrap();
        let tid = conn
            .query_row("SELECT id FROM threads", [], |row| row.get(0))
            .unwrap();
        knowledge::app_config::put(&conn, "knowledge.provider", f.provider).unwrap();
        knowledge::app_config::put_flag(&conn, knowledge::retry::ENABLED_KEY, true).unwrap();
        knowledge::set_error_at(&conn, tid, "HTTP 401 unauthorized", now, None, None).unwrap();
        assert!(
            !knowledge::retry::has_due(&conn, now + 86400).unwrap(),
            "unchanged credentials must not be retried on a timer"
        );
        let replacement = f.key.with_extension("fixed");
        private_write(&replacement, "file-token-two\n");
        fs::rename(replacement, &f.key).unwrap();
        assert!(knowledge::retry::has_due(&conn, now + 120).unwrap());
        assert_eq!(
            knowledge::auto_distill_worklist(&conn, 1, now + 120).unwrap(),
            vec![tid]
        );
        assert_eq!(
            knowledge::auto_distill_remaining_today(&conn, now + 120).unwrap(),
            49
        );
    }

    #[test]
    fn a_single_thread_auth_error_uses_the_source_from_before_the_reply() {
        use crate::{
            db::test_support::TestIndex,
            indexer::{self, ParsedMessage, ParsedThread},
            knowledge,
        };
        let f = Fixture::new("review-single-thread-rotation");
        let mut conn = TestIndex::new("review-single-thread-rotation");
        let now = chrono::Utc::now().timestamp();
        let source_id = indexer::source_id(&conn, "claude_code").unwrap();
        indexer::upsert_thread(
            &mut conn,
            source_id,
            &ParsedThread {
                external_id: "review-single-thread-rotation".into(),
                updated_at: Some(now - 3600),
                messages: (0..4)
                    .map(|i| ParsedMessage {
                        role: "user".into(),
                        text: format!("Message {i}"),
                        tool_name: None,
                        ts: Some(now - 3600),
                    })
                    .collect(),
                ..Default::default()
            },
        )
        .unwrap();
        let tid = conn
            .query_row("SELECT id FROM threads", [], |row| row.get(0))
            .unwrap();
        knowledge::app_config::put(&conn, "knowledge.provider", f.provider).unwrap();
        knowledge::app_config::put_flag(&conn, knowledge::retry::ENABLED_KEY, true).unwrap();
        let (source, key) = knowledge::retry::AttemptSource::resolve(&conn, f.provider).unwrap();
        assert_eq!(key.as_deref(), Some("file-token-one"));
        let replacement = f.key.with_extension("rotated");
        private_write(&replacement, "file-token-two\n");
        fs::rename(replacement, &f.key).unwrap();
        knowledge::set_attempt_error(&conn, tid, &anyhow!("HTTP 401 unauthorized"), &source)
            .unwrap();
        assert!(
            knowledge::retry::has_due(&conn, now + 120).unwrap(),
            "an in-flight old-key rejection must not block the already-corrected token"
        );
    }

    #[test]
    fn key_controls_do_not_overwrite_or_delete_an_external_credential() {
        let f = Fixture::new("file_write_controls");
        assert!(set_key(f.provider, "replacement").is_err());
        assert!(delete_key(f.provider).is_err());
        assert_eq!(fs::read_to_string(&f.key).unwrap(), "file-token-one\n");
        assert_eq!(
            get_key(f.provider).unwrap().as_deref(),
            Some("file-token-one")
        );
        fs::remove_file(&f.key).unwrap();
        assert!(set_key(f.provider, "replacement").is_err());
        assert!(delete_key(f.provider).is_err());
        assert!(!f.key.exists());
    }
}
