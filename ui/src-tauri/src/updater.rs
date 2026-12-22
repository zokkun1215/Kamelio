//! デスクトップ版の自動更新を Rust 側で実行する。
//!
//! JS に `plugin:updater` のコマンドを直接呼ぶ権限(`updater:default`)は与えず、
//! このモジュールのコマンドだけを公開する。ロック中・Tor 接続中・自動更新に
//! 対応しないバンドルでは拒否し、Tor 接続中の直接通信(IP 漏れ)やロック中の
//! 更新を防ぐ。チェック・ダウンロード・インストールの各段階で毎回確かめる。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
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
    downloading: AtomicBool,
    installing: AtomicBool,
}

static SLOT: OnceLock<Slot> = OnceLock::new();

fn slot() -> &'static Slot {
    SLOT.get_or_init(|| Slot {
        pending: Mutex::new(PendingUpdate {
            update: None,
            bytes: None,
        }),
        downloading: AtomicBool::new(false),
        installing: AtomicBool::new(false),
    })
}

/// ロック・アカウント切り替え時に、保持中の更新情報とダウンロード済みの
/// インストーラーを破棄する。
pub(crate) fn clear_pending() {
    if let Some(slot) = SLOT.get() {
        if let Ok(mut p) = slot.pending.lock() {
            *p = PendingUpdate {
                update: None,
                bytes: None,
            };
        }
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
fn ensure_allowed(state: &AppState) -> Result<(), String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let unlocked = state.client.lock().map(|c| c.is_some()).unwrap_or(false);
    let tor_enabled = state
        .app_data
        .lock()
        .map(|d| d.tor_enabled)
        .unwrap_or(true);
    gate_decision(unlocked, crate::platform::TOR_SUPPORTED, tor_enabled).map_err(str::to_owned)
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
    ensure_allowed(state)?;
    if !auto_install_bundle_supported() {
        return Err("update unsupported on this bundle".into());
    }
    clear_pending();
    let updater = app
        .updater_builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| format!("updater: {e}"))?;
    let update = updater
        .check()
        .await
        .map_err(|e| format!("update check: {e}"))?;
    // 取得中に Tor 接続へ切り替わった・ロックされた場合は結果を使わない。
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
    if slot().downloading.swap(true, Ordering::SeqCst) {
        return Err("update download already in progress".into());
    }
    struct Reset<'a>(&'a AtomicBool);
    impl Drop for Reset<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let _reset = Reset(&slot().downloading);
    let update = {
        let mut p = slot().pending.lock().map_err(|_| "lock poisoned")?;
        p.bytes = None;
        p.update.clone().ok_or("no update available")?
    };
    let app_chunk = app.clone();
    let app_finish = app.clone();
    let mut started = false;
    let bytes = update
        .download(
            move |chunk_length, content_length| {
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
        )
        .await
        .map_err(|e| format!("update download: {e}"))?;
    // ダウンロード中に Tor 接続へ切り替わった・ロックされた場合は保持しない。
    // Tor をオフに戻したあと再試行できるよう、更新情報そのものは残す
    // (ロック時は clear_session_caches が全体を破棄する)。
    if let Err(e) = ensure_allowed(state) {
        if let Ok(mut p) = slot().pending.lock() {
            p.bytes = None;
        }
        return Err(e);
    }
    let mut p = slot().pending.lock().map_err(|_| "lock poisoned")?;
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
