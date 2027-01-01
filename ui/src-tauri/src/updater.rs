//! デスクトップ版の自動更新を Rust 側で実行する。
//!
//! JS に `plugin:updater` のコマンドを直接呼ぶ権限(`updater:default`)は与えず、
//! このモジュールのコマンドだけを公開する。ロック中・Tor 接続中・自動更新に
//! 対応しないバンドルでは拒否し、Tor 接続中の直接通信(IP 漏れ)やロック中の
//! 更新を防ぐ。チェック・ダウンロード・インストールの各段階で毎回確かめる。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tauri::Emitter;
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::{AppState, UpdateMetadata};

struct PendingUpdate {
    update: Option<Update>,
    bytes: Option<Vec<u8>>,
}

struct Slot {
    pending: Mutex<PendingUpdate>,
    /// 保留中の更新情報が破棄・置き換えされるたびに進む世代。
    generation: AtomicU64,
    /// ダウンロード中の世代。0 はダウンロードなし。
    downloading: AtomicU64,
    installing: AtomicBool,
}

static SLOT: OnceLock<Slot> = OnceLock::new();

fn slot() -> &'static Slot {
    SLOT.get_or_init(|| Slot {
        pending: Mutex::new(PendingUpdate {
            update: None,
            bytes: None,
        }),
        generation: AtomicU64::new(1),
        downloading: AtomicU64::new(0),
        installing: AtomicBool::new(false),
    })
}

/// 保持中の更新情報とダウンロード済みのインストーラーを破棄し、
/// 進行中のダウンロード結果も無効化する。
fn clear_pending_in(slot: &Slot) {
    if let Ok(mut p) = slot.pending.lock() {
        slot.generation.fetch_add(1, Ordering::SeqCst);
        slot.downloading.store(0, Ordering::SeqCst);
        *p = PendingUpdate {
            update: None,
            bytes: None,
        };
    }
}

/// ロック・アカウント切り替え時に、保持中の更新情報とダウンロード済みの
/// インストーラーを破棄する。
pub(crate) fn clear_pending() {
    if let Some(slot) = SLOT.get() {
        clear_pending_in(slot);
    }
}

fn gate_decision(
    unlocked: bool,
    tor_supported: bool,
    tor_enabled: bool,
) -> Result<(), &'static str> {
    if !unlocked {
        return Err("locked");
    }
    if tor_supported && tor_enabled {
        return Err("tor blocked");
    }
    Ok(())
}

/// ロック解除済みで、かつ Tor 接続が無効なときだけ更新操作を許可する
/// (Tor 有効時は https://kamelio.top への直接通信で IP が漏れるため)。
/// Tor 設定が読めないときは有効側に倒す(フェイルクローズ)。
/// 呼び出し側が persist_lock を保持していること。
fn ensure_allowed_locked(state: &AppState) -> Result<(), String> {
    let unlocked = state.client.lock().map(|c| c.is_some()).unwrap_or(false);
    let tor_enabled = state
        .app_data
        .lock()
        .map(|d| d.tor_enabled)
        .unwrap_or(true);
    gate_decision(unlocked, crate::platform::TOR_SUPPORTED, tor_enabled).map_err(str::to_owned)
}

fn ensure_allowed(state: &AppState) -> Result<(), String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    ensure_allowed_locked(state)
}

/// 自動差し替えに対応するインストール形式(Windows NSIS / Linux AppImage・deb・rpm)
/// のときだけ許可する。Flatpak・MSI・app などはプラグインのマニフェスト選択が
/// 別形式を拾って失敗するため、フロントと同じ規則で Rust 側でも閉じる。
fn auto_install_bundle_supported() -> bool {
    use tauri::utils::config::BundleType;
    matches!(
        tauri::utils::platform::bundle_type(),
        Some(BundleType::Nsis | BundleType::AppImage | BundleType::Deb | BundleType::Rpm)
    )
}

/// updater のダウンロード進捗イベント(JS の UpdateDownloadEvent と同じ形)。
#[derive(Clone, serde::Serialize)]
#[serde(tag = "event", content = "data")]
pub(crate) enum UpdateDownloadEvent {
    #[serde(rename_all = "camelCase")]
    Started { content_length: Option<u64> },
    #[serde(rename_all = "camelCase")]
    Progress { chunk_length: usize },
    Finished,
}

pub(crate) async fn check(
    app: &tauri::AppHandle,
    state: &AppState,
) -> Result<Option<UpdateMetadata>, String> {
    if !auto_install_bundle_supported() {
        return Err("update unsupported on this bundle".into());
    }
    // 許可確認・保留破棄・世代取得を同じ persist_lock の下で行う。
    // 確認後に Tor 有効化・ロックが割り込み、その後に clear_pending で新しい
    // 世代を取って直接通信を始める、という競合を防ぐ。
    let gen = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        ensure_allowed_locked(state)?;
        clear_pending();
        slot().generation.load(Ordering::SeqCst)
    };
    let updater = app
        .updater_builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| format!("updater: {e}"))?;
    // clear_pending(Tor 有効化・ロック・アカウント切替)で世代が進んだら、
    // 進行中の check future を短い間隔(25ms)で見張って破棄する。
    let mut check_fut = Box::pin(updater.check());
    let update = loop {
        if slot().generation.load(Ordering::SeqCst) != gen {
            return Err("update cancelled".into());
        }
        match tokio::time::timeout(Duration::from_millis(25), check_fut.as_mut()).await {
            Ok(res) => break res.map_err(|e| format!("update check: {e}"))?,
            Err(_) => continue,
        }
    };
    // 取得中に Tor 接続・ロック・アカウント切替が起きた場合は結果を使わない。
    if slot().generation.load(Ordering::SeqCst) != gen {
        return Err("update cancelled".into());
    }
    ensure_allowed(state)?;
    let Some(update) = update else {
        clear_pending();
        return Ok(None);
    };
    let date = update
        .raw_json
        .get("pub_date")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .or_else(|| update.date.map(|d| d.to_string()));
    let meta = UpdateMetadata {
        version: update.version.clone(),
        body: update.body.clone(),
        date,
    };
    let mut p = slot().pending.lock().map_err(|_| "lock poisoned")?;
    if slot().generation.load(Ordering::SeqCst) != gen {
        return Err("update cancelled".into());
    }
    *p = PendingUpdate {
        update: Some(update),
        bytes: None,
    };
    Ok(Some(meta))
}

pub(crate) async fn download(app: &tauri::AppHandle, state: &AppState) -> Result<(), String> {
    ensure_allowed(state)?;
    if !auto_install_bundle_supported() {
        return Err("update unsupported on this bundle".into());
    }
    struct Reset<'a> {
        slot: &'a Slot,
        token: u64,
    }
    impl Drop for Reset<'_> {
        fn drop(&mut self) {
            let _ = self.slot.downloading.compare_exchange(
                self.token,
                0,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
    }
    let (gen, update) = {
        let mut p = slot().pending.lock().map_err(|_| "lock poisoned")?;
        let update = p.update.clone().ok_or("no update available")?;
        let gen = slot().generation.load(Ordering::SeqCst);
        if slot()
            .downloading
            .compare_exchange(0, gen, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("update download already in progress".into());
        }
        p.bytes = None;
        (gen, update)
    };
    let _reset = Reset {
        slot: slot(),
        token: gen,
    };
    let app_chunk = app.clone();
    let app_finish = app.clone();
    /// 更新インストーラーの現実的な上限。これを超える応答は署名検証前に破棄する。
    const MAX_UPDATE_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
    let downloaded = Arc::new(AtomicU64::new(0));
    let too_large = Arc::new(AtomicBool::new(false));
    let downloaded_cb = Arc::clone(&downloaded);
    let too_large_cb = Arc::clone(&too_large);
    let mut started = false;
    let mut download_fut = Box::pin(update.download(
        move |chunk_length, content_length| {
            let total = downloaded_cb
                .fetch_add(chunk_length as u64, Ordering::SeqCst)
                .saturating_add(chunk_length as u64);
            if total > MAX_UPDATE_DOWNLOAD_BYTES {
                too_large_cb.store(true, Ordering::SeqCst);
            }
            if !started {
                started = true;
                let _ = app_chunk.emit(
                    "update-download-progress",
                    UpdateDownloadEvent::Started { content_length },
                );
            }
            let _ = app_chunk.emit(
                "update-download-progress",
                UpdateDownloadEvent::Progress { chunk_length },
            );
        },
        move || {
            let _ = app_finish.emit("update-download-progress", UpdateDownloadEvent::Finished);
        },
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15 * 60);
    let bytes = loop {
        if slot().generation.load(Ordering::SeqCst) != gen {
            return Err("update cancelled".into());
        }
        if too_large.load(Ordering::SeqCst) {
            return Err("update download exceeds size limit".into());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("update download timed out".into());
        }
        match tokio::time::timeout(Duration::from_millis(25), download_fut.as_mut()).await {
            Ok(res) => break res.map_err(|e| format!("update download: {e}"))?,
            Err(_) => continue,
        }
    };
    // ダウンロード中に Tor 接続へ切り替わった・ロックされた場合は保持しない。
    // Tor をオフに戻したあと再試行できるよう、更新情報そのものは残す
    // (ロック時は clear_session_caches が全体を破棄する)。
    if slot().generation.load(Ordering::SeqCst) != gen {
        return Err("update cancelled".into());
    }
    if too_large.load(Ordering::SeqCst) || bytes.len() as u64 > MAX_UPDATE_DOWNLOAD_BYTES {
        return Err("update download exceeds size limit".into());
    }
    if let Err(e) = ensure_allowed(state) {
        if let Ok(mut p) = slot().pending.lock() {
            if slot().generation.load(Ordering::SeqCst) == gen {
                p.bytes = None;
            }
        }
        return Err(e);
    }
    let mut p = slot().pending.lock().map_err(|_| "lock poisoned")?;
    if slot().generation.load(Ordering::SeqCst) != gen {
        // ダウンロード中にロック・アカウント切り替え・再チェックがあった。
        // 古い結果を新しい保留情報へ書き込まない。
        return Err("update session changed".into());
    }
    p.bytes = Some(bytes);
    Ok(())
}

pub(crate) fn install(state: &AppState) -> Result<(), String> {
    ensure_allowed(state)?;
    if !auto_install_bundle_supported() {
        return Err("update unsupported on this bundle".into());
    }
    if slot().installing.swap(true, Ordering::SeqCst) {
        return Err("update install already in progress".into());
    }
    struct Reset<'a>(&'a AtomicBool);
    impl Drop for Reset<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let _reset = Reset(&slot().installing);
    let (update, bytes) = {
        let p = slot().pending.lock().map_err(|_| "lock poisoned")?;
        let update = p.update.clone().ok_or("no update available")?;
        let bytes = p.bytes.clone().ok_or("update not downloaded")?;
        (update, bytes)
    };
    // 失敗時はダウンロード済みの bytes を残して再試行できるようにする。
    update
        .restart_after_install(true)
        .install(&bytes)
        .map_err(|e| format!("update install: {e}"))?;
    if let Ok(mut p) = slot().pending.lock() {
        p.bytes = None;
        p.update = None;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_gate_requires_unlocked_and_no_tor() {
        assert_eq!(gate_decision(false, true, false), Err("locked"));
        assert_eq!(gate_decision(false, true, true), Err("locked"));
        assert_eq!(gate_decision(true, true, true), Err("tor blocked"));
        assert_eq!(gate_decision(true, true, false), Ok(()));
        assert_eq!(gate_decision(true, false, true), Ok(()));
    }

    #[test]
    fn clear_pending_invalidates_download_generation() {
        let slot = Slot {
            pending: Mutex::new(PendingUpdate {
                update: None,
                bytes: None,
            }),
            generation: AtomicU64::new(1),
            downloading: AtomicU64::new(0),
            installing: AtomicBool::new(false),
        };
        let gen = slot.generation.load(Ordering::SeqCst);
        assert!(slot
            .downloading
            .compare_exchange(0, gen, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok());
        clear_pending_in(&slot);
        assert_eq!(slot.downloading.load(Ordering::SeqCst), 0);
        assert_ne!(slot.generation.load(Ordering::SeqCst), gen);
    }

    #[test]
    fn download_event_shape_matches_frontend() {
        let started =
            serde_json::to_value(UpdateDownloadEvent::Started { content_length: Some(123) })
                .unwrap();
        assert_eq!(started["event"], "Started");
        assert_eq!(started["data"]["contentLength"], 123);
        let progress =
            serde_json::to_value(UpdateDownloadEvent::Progress { chunk_length: 456 }).unwrap();
        assert_eq!(progress["event"], "Progress");
        assert_eq!(progress["data"]["chunkLength"], 456);
        let finished = serde_json::to_value(UpdateDownloadEvent::Finished).unwrap();
        assert_eq!(finished["event"], "Finished");
    }
}
