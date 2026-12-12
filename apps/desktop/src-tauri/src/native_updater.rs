use crate::{db, jobs, knowledge, locks, AppResult};
use anyhow::Result;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager};
use tauri_plugin_updater::{Update, UpdaterExt};
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};

/// Generations share a read lease; either updater must hold the exclusive lease to install.
#[derive(Default)]
pub(crate) struct UpdateActivity(Arc<RwLock<()>>);

impl UpdateActivity {
    /// Refuse new paid work once an installation has reserved the app.
    pub(crate) fn enter(&self) -> Result<OwnedRwLockReadGuard<()>> {
        Arc::clone(&self.0).try_read_owned().map_err(|_| {
            anyhow::anyhow!("Callimachus is installing an update. Try again after it restarts.")
        })
    }
}

/// The existing app_config flag is off unless explicitly enabled on this index.
const AUTOMATIC_KEY: &str = "updates.automatic";
/// The native task also runs while the webview's timers are suspended or the window is hidden.
const CHECK_INTERVAL: Duration = Duration::from_secs(3 * 60 * 60);

/// Read the flag each round so a choice made by another app instance takes effect too.
fn automatic_enabled(conn: &rusqlite::Connection) -> Result<bool> {
    knowledge::app_config::get_flag(conn, AUTOMATIC_KEY)
}

/// Failed checks count as attempts, so offline machines still check at most every three hours.
fn check_due(enabled: bool, last: Option<Instant>, now: Instant) -> bool {
    enabled && last.is_none_or(|last| now.saturating_duration_since(last) >= CHECK_INTERVAL)
}

/// Automatic installation never overrides the configured fork key, transport or version verifier.
fn trusted_config(config: &serde_json::Value) -> bool {
    let Ok(active) = serde_json::from_value::<tauri_plugin_updater::Config>(config.clone()) else {
        return false;
    };
    let fork: serde_json::Value =
        serde_json::from_str(include_str!("../../../../custom/tauri.fork.conf.json"))
            .expect("the maintained fork updater configuration is valid JSON");
    active.require_signed_version
        && !active.allow_downgrades
        && !active.dangerous_insecure_transport_protocol
        && !active.dangerous_accept_invalid_certs
        && !active.dangerous_accept_invalid_hostnames
        && Some(active.pubkey.as_str()) == fork["plugins"]["updater"]["pubkey"].as_str()
        && serde_json::to_value(active.endpoints).ok()
            == Some(fork["plugins"]["updater"]["endpoints"].clone())
}

/// A forged manifest cannot redirect even a signed download outside the maintained fork.
fn fork_artifact(url: &str) -> bool {
    tauri::Url::parse(url).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str() == Some("github.com")
            && url.username().is_empty()
            && url.password().is_none()
            && url.port().is_none()
            && url
                .path()
                .starts_with("/balakumardev/callimachus/releases/download/")
    })
}

/// Unknown window state is busy, rather than permission to interrupt a draft.
fn window_is_idle(visible: Result<bool>, minimized: Result<bool>) -> bool {
    matches!((visible, minimized), (Ok(false), Ok(_)) | (Ok(_), Ok(true)))
}

/// Scheduled launches read without creating or migrating an index when updates are disabled.
pub(crate) fn background_enabled(index: &Path) -> bool {
    db::open_readonly(index)
        .and_then(|conn| automatic_enabled(&conn))
        .unwrap_or(false)
}

/// Holding the writer transaction also protects ordinary watcher batches and quick edits.
struct InstallGuard {
    _writer: rusqlite::Connection,
    _rewrite: locks::ProcessLock,
    _compact: jobs::JobGuard,
    _activity: OwnedRwLockWriteGuard<()>,
}

/// Claim before probing: new jobs see CompactJob/rewrite.lock and do not start during install.
fn claim_install_with_watcher(
    activity: &UpdateActivity,
    flags: &jobs::JobFlags,
    index: &Path,
    stop_watcher: impl FnOnce(u32) -> Result<()>,
) -> Result<InstallGuard> {
    let activity = Arc::clone(&activity.0)
        .try_write_owned()
        .map_err(|_| anyhow::anyhow!("A generation or another update is still running."))?;
    let compact = jobs::JobGuard::try_acquire(&flags.compact.0)
        .ok_or_else(|| anyhow::anyhow!("The index is being compacted."))?;
    let rewrite = match locks::acquire(index, locks::REWRITE_LOCK)? {
        locks::Acquire::Acquired(lock) => lock,
        locks::Acquire::Held(_) => anyhow::bail!("The index is being rewritten."),
    };
    if flags.index.0.is_set()
        || flags.catch_up.0.is_set()
        || flags.embed.is_running()
        || flags.distill.0.is_set()
    {
        anyhow::bail!("Callimachus is still indexing, embedding or distilling.");
    }
    for name in [locks::DISTILL_LOCK, locks::INDEX_LOCK, locks::EMBED_LOCK] {
        if locks::holder(index, name).is_some() {
            anyhow::bail!("A cal job is still running ({name}).");
        }
    }
    if locks::holder(index, locks::GUI_LOCK).is_some_and(|pid| pid != Some(std::process::id())) {
        anyhow::bail!("Another Callimachus app is still running.");
    }
    // Never wait out or cancel a writer: an idle round can retry after it has committed.
    let writer = db::open_sidecar_current_with(index, Duration::ZERO)?;
    writer.execute_batch("BEGIN IMMEDIATE")?;
    // Paid jobs and writes are excluded before a verified managed watcher may hand over.
    if let Some(watcher) = locks::holder(index, locks::WATCH_LOCK) {
        let pid = watcher.ok_or_else(|| anyhow::anyhow!("The watcher owner is unknown."))?;
        stop_watcher(pid)?;
        anyhow::ensure!(
            locks::wait_until_free(index, locks::WATCH_LOCK, Duration::from_secs(5)),
            "The managed watcher has not finished handing over."
        );
    }
    Ok(InstallGuard {
        _writer: writer,
        _rewrite: rewrite,
        _compact: compact,
        _activity: activity,
    })
}

/// Only the saved and loaded per-user Callimachus watcher may receive a handover signal.
#[cfg(any(target_os = "macos", test))]
fn managed_watcher_matches(home: &Path, saved: &serde_json::Value, loaded: &str, pid: u32) -> bool {
    let Some(user) = home.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let label = format!("com.{user}.callimachus-watch");
    let executable = home.join(".local/bin/cal");
    let plist = home
        .join("Library/LaunchAgents")
        .join(format!("{label}.plist"));
    let field = |name: &str, value: &str| {
        loaded
            .lines()
            .any(|line| line == format!("\t{name} = {value}"))
    };
    let arguments = loaded
        .split_once("\targuments = {\n")
        .and_then(|(_, rest)| rest.split_once("\n\t}").map(|(args, _)| args));
    saved["Label"].as_str() == Some(label.as_str())
        && saved["ProgramArguments"] == serde_json::json!([executable, "watch"])
        && saved["KeepAlive"].as_bool() == Some(true)
        && field("path", plist.to_string_lossy().as_ref())
        && field("program", executable.to_string_lossy().as_ref())
        && field("pid", pid.to_string().as_str())
        && arguments.is_some_and(|args| {
            args.lines()
                .map(str::trim)
                .eq([executable.to_string_lossy().as_ref(), "watch"])
        })
}

/// Signal only the verified launchd watcher; its existing KeepAlive restarts the installed app's cal.
#[cfg(target_os = "macos")]
fn stop_managed_watcher(home: &Path, pid: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::process::Command;
    let user = home
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("The managed watcher home is unavailable."))?;
    let label = format!("com.{user}.callimachus-watch");
    let plist = home
        .join("Library/LaunchAgents")
        .join(format!("{label}.plist"));
    let service = format!("gui/{}/{label}", std::fs::metadata(home)?.uid());
    let saved = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(plist)
        .output()?;
    let loaded = Command::new("/bin/launchctl")
        .args(["print", &service])
        .output()?;
    anyhow::ensure!(
        saved.status.success() && loaded.status.success(),
        "The watcher is not the managed launchd service."
    );
    anyhow::ensure!(
        managed_watcher_matches(
            home,
            &serde_json::from_slice(&saved.stdout)?,
            std::str::from_utf8(&loaded.stdout)?,
            pid
        ),
        "The watcher service does not match the approved Callimachus job."
    );
    let stopped = Command::new("/bin/launchctl")
        .args(["kill", "SIGTERM", &service])
        .output()?;
    anyhow::ensure!(
        stopped.status.success(),
        "The managed watcher could not hand over."
    );
    Ok(())
}

/// Automatic watcher handover is macOS-only; other live watchers still defer installation.
#[cfg(not(target_os = "macos"))]
fn stop_managed_watcher(_home: &Path, _pid: u32) -> Result<()> {
    anyhow::bail!("A cal watcher is still running.")
}

/// Refuse links or non-directories before rotating the updater's exact owned bundle paths.
fn bundle_exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => Ok(true),
        Ok(_) => anyhow::bail!(
            "The rollback path is not a real directory: {}",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Keep exactly one previous app; copy/verification failures leave the last good rollback intact.
fn keep_previous(
    source: &Path,
    root: &Path,
    copy: impl FnOnce(&Path, &Path) -> Result<()>,
) -> Result<()> {
    bundle_exists(root)?;
    db::create_private_dir(root)?;
    let previous = root.join("previous.app");
    let pending = root.join("pending.app");
    let retired = root.join("retired.app");
    let has_previous = bundle_exists(&previous)?;
    let has_pending = bundle_exists(&pending)?;
    if bundle_exists(&retired)? {
        if has_previous {
            std::fs::remove_dir_all(&retired)?;
        } else {
            std::fs::rename(&retired, &previous)?;
        }
    }
    if has_pending {
        std::fs::remove_dir_all(&pending)?;
    }
    if let Err(error) = copy(source, &pending) {
        if bundle_exists(&pending)? {
            std::fs::remove_dir_all(&pending)?;
        }
        return Err(error);
    }
    anyhow::ensure!(bundle_exists(&pending)?, "The previous app was not copied.");
    if bundle_exists(&previous)? {
        std::fs::rename(&previous, &retired)?;
    }
    if let Err(error) = std::fs::rename(&pending, &previous) {
        if bundle_exists(&retired)? {
            std::fs::rename(&retired, &previous)?;
        }
        return Err(error.into());
    }
    if bundle_exists(&retired)? {
        std::fs::remove_dir_all(&retired)?;
    }
    Ok(())
}

/// Manual IPC leases use the same exclusive activity guard as the native automatic task.
#[derive(Default)]
pub(crate) struct UpdateState {
    pub(crate) activity: UpdateActivity,
    manual: Mutex<Option<(u64, InstallGuard)>>,
    sequence: AtomicU64,
}

impl UpdateState {
    /// Token cleanup is conditional; process exit releases whichever manual lease remains.
    fn release(&self, token: Option<u64>) -> Result<()> {
        let mut manual = self
            .manual
            .lock()
            .map_err(|_| anyhow::anyhow!("Update lease unavailable."))?;
        if token.is_none_or(|token| manual.as_ref().is_some_and(|(held, _)| *held == token)) {
            manual.take();
        }
        Ok(())
    }
}

/// Settings exposes availability rather than allowing an upstream or unsigned build to opt in.
#[derive(serde::Serialize)]
pub(crate) struct AutomaticUpdates {
    enabled: bool,
    supported: bool,
}

/// This policy deliberately supports only the two macOS maintained-fork installations.
fn supported(app: &AppHandle) -> bool {
    cfg!(target_os = "macos")
        && app
            .config()
            .plugins
            .0
            .get("updater")
            .is_some_and(trusted_config)
}

/// Keep the saved preference in SQLite, not browser storage or a second updater configuration.
#[tauri::command]
pub(crate) async fn automatic_updates(
    app: AppHandle,
    pool: tauri::State<'_, db::ReadPool>,
) -> AppResult<AutomaticUpdates> {
    crate::read_blocking(&pool, move |conn| {
        Ok(AutomaticUpdates {
            enabled: automatic_enabled(conn)?,
            supported: supported(&app),
        })
    })
    .await
}

/// Enabling does not change endpoint, signing key, downgrade policy, or any credentials.
#[tauri::command]
pub(crate) async fn set_automatic_updates(app: AppHandle, on: bool) -> AppResult<()> {
    if on && !supported(&app) {
        return Err(anyhow::anyhow!(
            "Automatic updates require the signed maintained-fork macOS build."
        )
        .into());
    }
    crate::write_blocking(&app, move |conn| {
        knowledge::app_config::put_flag(conn, AUTOMATIC_KEY, on)
    })
    .await
}

/// Reserve the app and retain its bundle before the existing JavaScript updater installs.
#[tauri::command]
pub(crate) async fn prepare_update(app: AppHandle) -> AppResult<u64> {
    crate::blocking(move || {
        let state = app.state::<UpdateState>();
        let guard = claim_for_app(&app)?;
        backup_current(&app)?;
        let token = state.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        *state
            .manual
            .lock()
            .map_err(|_| anyhow::anyhow!("Update lease unavailable."))? = Some((token, guard));
        Ok(token)
    })
    .await
}

/// A failed download/install/relaunch releases only its own lease, never a later install's.
#[tauri::command]
pub(crate) async fn finish_update(app: AppHandle, token: u64) -> AppResult<()> {
    crate::blocking(move || app.state::<UpdateState>().release(Some(token))).await
}

/// A restarted --background process must not see the old manual install's leases as busy.
pub(crate) fn release_on_exit(app: &AppHandle) {
    if let Some(state) = app.try_state::<UpdateState>() {
        if let Err(error) = state.release(None) {
            app_log!("[updater] release on exit: {error:#}");
        }
    }
}

/// An app that failed to reserve gui.lock must not replace a bundle another app is using.
fn claim_for_app(app: &AppHandle) -> Result<InstallGuard> {
    let gui = app.state::<crate::GuiLock>();
    anyhow::ensure!(
        gui.held.lock().is_ok_and(|held| held.is_some()),
        "Another Callimachus app owns this index."
    );
    claim_install_with_watcher(
        &app.state::<UpdateState>().activity,
        &app.state::<jobs::JobFlags>(),
        &db::default_index_path(),
        |pid| stop_managed_watcher(&app.path().home_dir()?, pid),
    )
}

/// Copy the installed bundle with macOS metadata intact; Tauri still owns download and swap.
#[cfg(target_os = "macos")]
fn backup_current(app: &AppHandle) -> Result<()> {
    let executable = tauri::process::current_binary(&app.env())?;
    let source = tauri_plugin_updater::extract_path_from_executable(&executable)?;
    anyhow::ensure!(
        source
            .extension()
            .is_some_and(|extension| extension == "app"),
        "Updates require an installed app bundle."
    );
    let root = app.path().app_data_dir()?.join("update-rollback");
    keep_previous(&source, &root, |source, staged| {
        for bundle in [source, staged] {
            if bundle == staged {
                let copied = std::process::Command::new("/usr/bin/ditto")
                    .arg(source)
                    .arg(staged)
                    .status()?;
                anyhow::ensure!(copied.success(), "The previous app could not be retained.");
            }
            let verified = std::process::Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(bundle)
                .status()?;
            anyhow::ensure!(
                verified.success(),
                "The previous app's code signature did not verify."
            );
        }
        Ok(())
    })
}

/// Other platforms retain their existing Tauri installer behavior; automatic mode is macOS-only.
#[cfg(not(target_os = "macos"))]
fn backup_current(_app: &AppHandle) -> Result<()> {
    Ok(())
}

/// A visible, unminimized window may hold an unsaved draft even when no LLM is running.
fn idle_window(app: &AppHandle) -> bool {
    app.get_webview_window("main").is_some_and(|window| {
        window_is_idle(
            window.is_visible().map_err(Into::into),
            window.is_minimized().map_err(Into::into),
        )
    })
}

/// Check and download through Tauri's configured signature and signed-version verifier only.
async fn download_update(app: &AppHandle) -> Result<Option<(Update, Vec<u8>)>> {
    let Some(update) = app
        .updater_builder()
        .timeout(Duration::from_secs(90))
        .build()?
        .check()
        .await?
    else {
        return Ok(None);
    };
    anyhow::ensure!(
        fork_artifact(update.download_url.as_str()),
        "The update is not a maintained-fork release asset."
    );
    let bytes = update.download(|_, _| {}, || {}).await?;
    Ok(Some((update, bytes)))
}

/// Native polling survives a hidden/suspended webview and re-reads opt-in before every install.
pub(crate) fn spawn(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut last_check = None;
        let mut pending = None;
        loop {
            let pool = app.state::<db::ReadPool>();
            let enabled = supported(&app)
                && crate::read_blocking(&pool, automatic_enabled)
                    .await
                    .unwrap_or(false);
            if !enabled {
                pending = None;
                if crate::background_launch(&app) {
                    app.exit(0);
                    return;
                }
            } else {
                let now = Instant::now();
                if check_due(true, last_check, now) {
                    last_check = Some(now);
                    match download_update(&app).await {
                        Ok(found) => pending = found,
                        Err(error) => app_log!("[updater] automatic check/download: {error:#}"),
                    }
                }
                if pending.is_some() && idle_window(&app) {
                    let claimed = {
                        let app = app.clone();
                        crate::blocking(move || Ok(claim_for_app(&app).ok())).await
                    };
                    if let Ok(Some(guard)) = claimed {
                        let (update, bytes) = pending.take().expect("pending update was present");
                        let install_app = app.clone();
                        let result = crate::blocking(move || {
                            // Recheck after taking all leases, then again after the bundle copy.
                            if !automatic_enabled(&guard._writer)? || !idle_window(&install_app) {
                                return Ok(false);
                            }
                            backup_current(&install_app)?;
                            if !idle_window(&install_app) {
                                return Ok(false);
                            }
                            update.install(bytes)?;
                            app_log!("[updater] installed signed fork release {}", update.version);
                            // Retain the idle leases until this process exits for Tauri's relaunch.
                            restart_hidden(&install_app, guard)
                        })
                        .await;
                        if let Err(error) = result {
                            app_log!("[updater] automatic install deferred/failed: {error}");
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

/// Use Tauri's own relaunch path, with one argument so an automatic restart stays hidden.
fn restart_hidden(app: &AppHandle, _guard: InstallGuard) -> Result<bool> {
    let mut environment = app.env();
    environment.args_os.truncate(1);
    environment.args_os.push("--background".into());
    app.cleanup_before_exit();
    app.state::<crate::GuiLock>().release();
    tauri::process::restart(&environment)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn claim_install(
        activity: &UpdateActivity,
        flags: &jobs::JobFlags,
        index: &Path,
    ) -> Result<InstallGuard> {
        claim_install_with_watcher(activity, flags, index, |_| {
            anyhow::bail!("An unmanaged watcher is still running.")
        })
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join("opencode")
                .join(format!("callimachus-updater-{}", uuid::Uuid::new_v4()));
            db::create_private_dir(&path).unwrap();
            Self(path)
        }

        fn index(&self) -> PathBuf {
            let index = self.0.join("index.db");
            drop(db::open(&index).unwrap());
            index
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn automatic_updates_are_opt_in_and_read_the_persisted_flag() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE app_config (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .unwrap();
        assert!(!automatic_enabled(&conn).unwrap());
        knowledge::app_config::put_flag(&conn, "updates.automatic", true).unwrap();
        assert!(automatic_enabled(&conn).unwrap());
        knowledge::app_config::put_flag(&conn, "updates.automatic", false).unwrap();
        assert!(!automatic_enabled(&conn).unwrap());
    }

    #[test]
    fn scheduled_launch_requires_saved_opt_in_and_never_creates_an_index() {
        let dir = TestDir::new();
        let missing = dir.0.join("missing.db");
        assert!(!background_enabled(&missing));
        assert!(!missing.exists());
        let index = dir.index();
        assert!(!background_enabled(&index));
        let conn = db::open(&index).unwrap();
        knowledge::app_config::put_flag(&conn, "updates.automatic", true).unwrap();
        assert!(background_enabled(&index));
        knowledge::app_config::put_flag(&conn, "updates.automatic", false).unwrap();
        assert!(!background_enabled(&index));
    }

    #[test]
    fn checks_start_on_opt_in_and_do_not_repeat_before_three_hours() {
        let now = Instant::now();
        assert!(!check_due(false, None, now));
        assert!(check_due(true, None, now));
        assert!(!check_due(
            true,
            Some(now),
            now + Duration::from_secs(10_799)
        ));
        assert!(check_due(
            true,
            Some(now),
            now + Duration::from_secs(10_800)
        ));
        assert!(!check_due(
            false,
            Some(now),
            now + Duration::from_secs(21_600)
        ));
    }

    #[test]
    fn automatic_updates_refuse_other_keys_endpoints_and_unsafe_verification() {
        let fork: serde_json::Value =
            serde_json::from_str(include_str!("../../../../custom/tauri.fork.conf.json")).unwrap();
        let config = &fork["plugins"]["updater"];
        assert!(trusted_config(config));
        for (key, value) in [
            ("pubkey", serde_json::json!("another-key")),
            (
                "endpoints",
                serde_json::json!([
                    "https://github.com/another/callimachus/releases/latest/download/latest.json"
                ]),
            ),
            ("requireSignedVersion", serde_json::json!(false)),
            ("allowDowngrades", serde_json::json!(true)),
            ("dangerousAcceptInvalidCerts", serde_json::json!(true)),
            ("dangerousAcceptInvalidHostnames", serde_json::json!(true)),
            (
                "dangerousInsecureTransportProtocol",
                serde_json::json!(true),
            ),
        ] {
            let mut altered = config.clone();
            altered[key] = value;
            assert!(!trusted_config(&altered), "accepted unsafe {key}");
        }
    }

    #[test]
    fn automatic_downloads_are_limited_to_the_maintained_fork_release_assets() {
        assert!(fork_artifact("https://github.com/balakumardev/callimachus/releases/download/v0.12.4-custom.5/Callimachus.app.tar.gz"));
        for url in [
            "http://github.com/balakumardev/callimachus/releases/download/v1/app.tar.gz",
            "https://github.com/BetaBots-LLC/callimachus/releases/download/v1/app.tar.gz",
            "https://github.com.evil.test/balakumardev/callimachus/releases/download/v1/app.tar.gz",
            "https://user@github.com/balakumardev/callimachus/releases/download/v1/app.tar.gz",
            "https://github.com/balakumardev/callimachus/releases/download/../../other/app.tar.gz",
        ] {
            assert!(!fork_artifact(url), "accepted {url}");
        }
    }

    #[test]
    fn automatic_restart_waits_for_hidden_or_minimized_and_fails_closed() {
        assert!(window_is_idle(Ok(false), Ok(false)));
        assert!(window_is_idle(Ok(true), Ok(true)));
        assert!(!window_is_idle(Ok(true), Ok(false)));
        assert!(!window_is_idle(
            Err(anyhow::anyhow!("window unavailable")),
            Ok(false)
        ));
        assert!(!window_is_idle(
            Ok(true),
            Err(anyhow::anyhow!("state unavailable"))
        ));
    }

    #[test]
    fn install_guard_excludes_llm_work_manual_installs_and_new_writers() {
        let dir = TestDir::new();
        let index = dir.index();
        let activity = UpdateActivity::default();
        let flags = jobs::JobFlags::default();
        let guard = claim_install(&activity, &flags, &index).unwrap();
        assert!(
            activity.enter().is_err(),
            "a generation started during install"
        );
        assert!(claim_install(&activity, &flags, &index).is_err());
        assert!(jobs::claim_index_all(&flags).is_none());
        assert!(locks::holder(&index, locks::REWRITE_LOCK).is_some());
        let writer = db::open_sidecar_current_with(&index, Duration::ZERO).unwrap();
        assert!(knowledge::app_config::put(&writer, "guard-test", "blocked").is_err());
        drop(guard);
        assert!(activity.enter().is_ok());
        assert!(!flags.compact.0.is_set());
        assert!(locks::wait_until_free(
            &index,
            locks::REWRITE_LOCK,
            Duration::from_secs(5)
        ));
        knowledge::app_config::put(&writer, "guard-test", "released").unwrap();
    }

    #[tokio::test]
    async fn a_project_brief_cannot_start_during_installation() {
        let dir = TestDir::new();
        let index = dir.index();
        let pool = db::read_pool(&index, 2).unwrap();
        let activity = UpdateActivity::default();
        let flags = jobs::JobFlags::default();
        let _guard = claim_install(&activity, &flags, &index).unwrap();
        let error =
            crate::project_brief_with_activity(&pool, &activity, dir.0.to_string_lossy().into())
                .await
                .unwrap_err();
        assert!(
            error.to_string().contains("installing an update"),
            "a paid brief must be refused by the install lease before engine resolution: {error}"
        );
    }

    #[tokio::test]
    async fn a_memory_brief_cannot_start_or_write_during_installation() {
        let dir = TestDir::new();
        let index = dir.index();
        let pool = db::read_pool(&index, 2).unwrap();
        let activity = UpdateActivity::default();
        let flags = jobs::JobFlags::default();
        let _guard = claim_install(&activity, &flags, &index).unwrap();
        assert!(
            crate::write_project_memory_with_activity(
                &pool,
                &activity,
                dir.0.join("project").to_string_lossy().into(),
                true
            )
            .await
            .is_err(),
            "an installation must exclude the full memory-brief lifetime"
        );
        assert!(!dir.0.join("project/.callimachus/memory.md").exists());
    }

    #[test]
    fn stale_manual_cleanup_cannot_release_a_later_install_but_exit_can() {
        let dir = TestDir::new();
        let index = dir.index();
        let state = UpdateState::default();
        let flags = jobs::JobFlags::default();
        let guard = claim_install(&state.activity, &flags, &index).unwrap();
        *state.manual.lock().unwrap() = Some((17, guard));
        state.release(Some(16)).unwrap();
        assert!(state.activity.enter().is_err());
        state.release(Some(17)).unwrap();
        assert!(state.activity.enter().is_ok());
        let guard = claim_install(&state.activity, &flags, &index).unwrap();
        *state.manual.lock().unwrap() = Some((18, guard));
        state.release(Some(17)).unwrap();
        assert!(state.activity.enter().is_err());
        state.release(None).unwrap();
        assert!(state.activity.enter().is_ok());
        assert!(!flags.compact.0.is_set());
    }

    #[test]
    fn installs_defer_for_active_llm_or_any_local_job() {
        let dir = TestDir::new();
        let index = dir.index();
        let activity = UpdateActivity::default();
        let flags = jobs::JobFlags::default();
        let generation = activity.enter().unwrap();
        assert!(claim_install(&activity, &flags, &index).is_err());
        drop(generation);
        for flag in [
            &flags.index.0,
            &flags.catch_up.0,
            &flags.embed.running,
            &flags.distill.0,
            &flags.compact.0,
        ] {
            let job = jobs::JobGuard::try_acquire(flag).unwrap();
            assert!(claim_install(&activity, &flags, &index).is_err());
            drop(job);
        }
        assert!(claim_install(&activity, &flags, &index).is_ok());
    }

    #[test]
    fn installs_defer_for_foreign_jobs_and_do_not_leave_a_claim_behind() {
        let dir = TestDir::new();
        let index = dir.index();
        let activity = UpdateActivity::default();
        let flags = jobs::JobFlags::default();
        for name in [
            locks::WATCH_LOCK,
            locks::DISTILL_LOCK,
            locks::INDEX_LOCK,
            locks::EMBED_LOCK,
            locks::REWRITE_LOCK,
        ] {
            let locks::Acquire::Acquired(job) = locks::acquire(&index, name).unwrap() else {
                panic!("fixture lock was held");
            };
            assert!(
                claim_install(&activity, &flags, &index).is_err(),
                "ignored {name}"
            );
            assert!(!flags.compact.0.is_set());
            assert!(activity.enter().is_ok());
            drop(job);
            assert!(locks::wait_until_free(&index, name, Duration::from_secs(5)));
        }
    }

    #[test]
    fn an_idle_managed_watcher_hands_over_only_after_paid_work_is_excluded() {
        let dir = TestDir::new();
        let index = dir.index();
        let activity = UpdateActivity::default();
        let flags = jobs::JobFlags::default();
        let locks::Acquire::Acquired(watcher) = locks::acquire(&index, locks::WATCH_LOCK).unwrap()
        else {
            panic!("fixture watcher lock was held");
        };
        let mut watcher = Some(watcher);
        let locks::Acquire::Acquired(paid) = locks::acquire(&index, locks::DISTILL_LOCK).unwrap()
        else {
            panic!("fixture distill lock was held");
        };
        assert!(
            claim_install_with_watcher(&activity, &flags, &index, |_| panic!(
                "a paid request must never be stopped"
            ))
            .is_err()
        );
        drop(paid);
        assert!(locks::wait_until_free(
            &index,
            locks::DISTILL_LOCK,
            Duration::from_secs(5)
        ));
        let guard = claim_install_with_watcher(&activity, &flags, &index, |pid| {
            assert_eq!(pid, std::process::id());
            assert!(locks::holder(&index, locks::REWRITE_LOCK).is_some());
            assert!(activity.enter().is_err());
            drop(watcher.take());
            Ok(())
        });
        assert!(
            guard.is_ok(),
            "an idle verified watcher must not block native updates forever"
        );
        assert!(
            watcher.is_none(),
            "the updater did not request the idle watcher handover"
        );
    }

    #[test]
    fn watcher_handover_requires_the_exact_saved_and_loaded_job_and_pid() {
        let home = Path::new("/Users/callimachus-user");
        let saved = serde_json::json!({"Label":"com.callimachus-user.callimachus-watch", "ProgramArguments":["/Users/callimachus-user/.local/bin/cal", "watch"], "KeepAlive":true});
        let loaded = "gui/503/com.callimachus-user.callimachus-watch = {\n\tpath = /Users/callimachus-user/Library/LaunchAgents/com.callimachus-user.callimachus-watch.plist\n\tprogram = /Users/callimachus-user/.local/bin/cal\n\targuments = {\n\t\t/Users/callimachus-user/.local/bin/cal\n\t\twatch\n\t}\n\tpid = 1234\n}";
        assert!(managed_watcher_matches(home, &saved, loaded, 1234));
        assert!(!managed_watcher_matches(home, &saved, loaded, 9999));
        for changed in [
            loaded.replace("\t\twatch\n", "\t\tindex\n"),
            loaded.replace(".local/bin/cal", "Applications/another"),
            loaded.replace("LaunchAgents/com.", "LaunchAgents/other."),
        ] {
            assert!(!managed_watcher_matches(home, &saved, &changed, 1234));
        }
        for (key, value) in [
            ("Label", serde_json::json!("another-service")),
            (
                "ProgramArguments",
                serde_json::json!(["/Users/callimachus-user/.local/bin/cal", "distill"]),
            ),
            ("KeepAlive", serde_json::json!(false)),
        ] {
            let mut changed = saved.clone();
            changed[key] = value;
            assert!(!managed_watcher_matches(home, &changed, loaded, 1234));
        }
    }

    #[test]
    fn an_active_sqlite_writer_defers_install_without_cancelling_it() {
        let dir = TestDir::new();
        let index = dir.index();
        let writer = db::open_sidecar_current_with(&index, Duration::ZERO).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let activity = UpdateActivity::default();
        let flags = jobs::JobFlags::default();
        assert!(claim_install(&activity, &flags, &index).is_err());
        knowledge::app_config::put(&writer, "still-writing", "1").unwrap();
        writer.execute_batch("COMMIT").unwrap();
        assert!(claim_install(&activity, &flags, &index).is_ok());
    }

    #[test]
    fn previous_bundle_is_retained_and_replaced_only_after_a_good_copy() {
        let dir = TestDir::new();
        let root = dir.0.join("rollback");
        let source = dir.0.join("Callimachus.app");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("binary"), b"signed-current").unwrap();
        let copy = |from: &Path, to: &Path| -> Result<()> {
            std::fs::create_dir(to)?;
            std::fs::copy(from.join("binary"), to.join("binary"))?;
            Ok(())
        };
        keep_previous(&source, &root, copy).unwrap();
        assert_eq!(
            std::fs::read(root.join("previous.app/binary")).unwrap(),
            b"signed-current"
        );
        std::fs::write(source.join("binary"), b"signed-next").unwrap();
        assert!(keep_previous(&source, &root, |_, staged| {
            std::fs::create_dir(staged)?;
            anyhow::bail!("signature or copy failure")
        })
        .is_err());
        assert_eq!(
            std::fs::read(root.join("previous.app/binary")).unwrap(),
            b"signed-current"
        );
        keep_previous(&source, &root, copy).unwrap();
        assert_eq!(
            std::fs::read(root.join("previous.app/binary")).unwrap(),
            b"signed-next"
        );
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            1,
            "rollback retention grew"
        );
        assert_eq!(
            std::fs::read(source.join("binary")).unwrap(),
            b"signed-next"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rollback_rotation_refuses_symlinks_without_touching_their_targets() {
        let dir = TestDir::new();
        let target = dir.0.join("unrelated");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("keep"), b"untouched").unwrap();
        let root = dir.0.join("rollback");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&target, root.join("pending.app")).unwrap();
        assert!(keep_previous(Path::new("unused"), &root, |_, _| panic!(
            "must refuse first"
        ))
        .is_err());
        assert_eq!(std::fs::read(target.join("keep")).unwrap(), b"untouched");
    }
}
