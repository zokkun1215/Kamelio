// kamelio Tauri ホスト。
//
// 永続化規律(§15.7)をここに内包する: 状態を変更する操作は
// 「暗号化 → export_state → Vault 永続化 → ネットワーク送信」の順序を守る。
// UI 側にこの規律を守らせないことが設計の要点。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use kamelio_client::Client;
use kamelio_core::account::{Account, NewAccount};
use kamelio_core::recovery::RecoveryPhrase;
use kamelio_core::vault::Vault;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::Manager;
use zeroize::Zeroizing;

/// アプリ全体の状態。クライアントはロック中は None。
struct AppState {
    /// アンロック済みのクライアント。
    client: Mutex<Option<Client>>,
    /// スナップショット export に必要なエントロピー(ロック中は破棄)。
    entropy: Mutex<Option<Zeroizing<[u8; 32]>>>,
    /// Vault シール用パスワード(ロック中は破棄)。
    password: Mutex<Option<Zeroizing<String>>>,
    /// オンボーディング途中の新規アカウント(パスワード確定前)。
    pending: Mutex<Option<NewAccount>>,
    vault_path: PathBuf,
}

#[derive(Serialize)]
struct Status {
    onboarded: bool,
    unlocked: bool,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Vault を原子的に書き出す(§24.4: 一時ファイル+rename)。
/// 永続化規律: ネットワーク送信は必ずこの成功後に行うこと。
fn persist_vault(state: &AppState) -> Result<(), String> {
    let snapshot = {
        let c = state.client.lock().map_err(|_| "lock poisoned")?;
        let e = state.entropy.lock().map_err(|_| "lock poisoned")?;
        match (c.as_ref(), e.as_ref()) {
            (Some(client), Some(entropy)) => {
                client.export_state(entropy).map_err(|_| "export failed")?
            }
            _ => return Err("locked".into()),
        }
    };
    let password = state
        .password
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone()
        .ok_or("no password")?;
    let data = Vault::seal(password.as_bytes(), &snapshot).map_err(|_| "seal failed")?;
    let tmp = state.vault_path.with_extension("tmp");
    std::fs::write(&tmp, &data).map_err(|_| "write failed")?;
    std::fs::rename(&tmp, &state.vault_path).map_err(|_| "rename failed")?;
    Ok(())
}

/// スナップショット内の entropy を取り出す(export に再利用)。
fn extract_entropy(snapshot: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let v = kamelio_cbor::decode(snapshot).map_err(|_| "bad snapshot cbor")?;
    let b = v.get_bytes("entropy").ok_or("no entropy")?;
    if b.len() != 32 {
        return Err("bad entropy len".into());
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(b);
    Ok(out)
}

// --- Tauri コマンド ---

#[tauri::command]
fn get_status(state: tauri::State<AppState>) -> Status {
    let unlocked = state.client.lock().map(|c| c.is_some()).unwrap_or(false);
    Status {
        onboarded: state.vault_path.exists(),
        unlocked,
    }
}

#[tauri::command]
fn create_account(state: tauri::State<AppState>) -> Result<String, String> {
    let new = Account::create(now()).map_err(|_| "account creation failed")?;
    let phrase = new.recovery_phrase.as_str().to_string();
    *state.pending.lock().map_err(|_| "lock poisoned")? = Some(new);
    Ok(phrase)
}

#[tauri::command]
fn finalize_account(password: String, state: tauri::State<AppState>) -> Result<(), String> {
    if password.len() < 8 {
        return Err("password too short".into());
    }
    let pending = state
        .pending
        .lock()
        .map_err(|_| "lock poisoned")?
        .take()
        .ok_or("no pending account")?;
    let entropy = pending
        .recovery_phrase
        .to_entropy()
        .map_err(|_| "bad phrase")?;
    let client = Client::new(pending.account, 5, 5);
    *state.client.lock().map_err(|_| "lock poisoned")? = Some(client);
    *state.entropy.lock().map_err(|_| "lock poisoned")? = Some(entropy);
    *state.password.lock().map_err(|_| "lock poisoned")? = Some(Zeroizing::new(password));
    persist_vault(&state)?;
    Ok(())
}

#[tauri::command]
fn restore_account(
    phrase: String,
    password: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    if password.len() < 8 {
        return Err("password too short".into());
    }
    let parsed = RecoveryPhrase::parse(&phrase);
    let entropy = parsed.to_entropy().map_err(|_| "invalid recovery phrase")?;
    let new = Account::restore(&parsed, now()).map_err(|_| "restore failed")?;
    let client = Client::new(new.account, 5, 5);
    *state.client.lock().map_err(|_| "lock poisoned")? = Some(client);
    *state.entropy.lock().map_err(|_| "lock poisoned")? = Some(entropy);
    *state.password.lock().map_err(|_| "lock poisoned")? = Some(Zeroizing::new(password));
    persist_vault(&state)?;
    Ok(())
}

#[tauri::command]
fn unlock(password: String, state: tauri::State<AppState>) -> Result<bool, String> {
    let data = std::fs::read(&state.vault_path).map_err(|_| "vault not found")?;
    let snapshot = Vault::open(password.as_bytes(), &data).map_err(|_| "wrong password")?;
    let entropy = extract_entropy(&snapshot)?;
    let (client, _next_root) = Client::import_state(&snapshot).map_err(|_| "bad snapshot")?;
    *state.client.lock().map_err(|_| "lock poisoned")? = Some(client);
    *state.entropy.lock().map_err(|_| "lock poisoned")? = Some(entropy);
    *state.password.lock().map_err(|_| "lock poisoned")? = Some(Zeroizing::new(password));
    Ok(true)
}

#[tauri::command]
fn lock_app(state: tauri::State<AppState>) {
    if let Ok(mut c) = state.client.lock() {
        *c = None;
    }
    if let Ok(mut e) = state.entropy.lock() {
        *e = None;
    }
    if let Ok(mut p) = state.password.lock() {
        *p = None;
    }
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::path::PathBuf::from("."));
            std::fs::create_dir_all(&dir).ok();
            app.manage(AppState {
                client: Mutex::new(None),
                entropy: Mutex::new(None),
                password: Mutex::new(None),
                pending: Mutex::new(None),
                vault_path: dir.join("kamelio-vault.bin"),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            create_account,
            finalize_account,
            restore_account,
            unlock,
            lock_app,
        ])
        .run(tauri::generate_context!())
        .expect("error while running kamelio");
}
