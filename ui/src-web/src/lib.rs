//! kamelio ブラウザ版: 共有エンジン(ui/src-tauri/src の app.rs と engine/)を WebAssembly にし、
//! Web Worker の中で動かす。JS からは `kamelio_start` → `kamelio_invoke`(コマンド名と
//! JSON の引数。Tauri の invoke と同じ形)→ `kamelio_run_deferred` の順に呼ぶ。
//!
//! 共有コードの `tauri::...` は kamelio-tauri-shim が、ファイル・時刻・通信・スレッドは
//! platform.rs が引き受ける。暗号処理・鍵・Vault はすべてこの Worker の中に閉じる。

#[path = "../../src-tauri/src/engine.rs"]
mod engine;
mod platform;

include!("../../src-tauri/src/app.rs");

use wasm_bindgen::prelude::*;

/// 仮想ファイルシステム上のデータディレクトリ。
const DATA_DIR: &str = "/kamelio";

fn handler() -> tauri::Handler {
    tauri::generate_handler![
            get_status,
            create_account,
            finalize_account,
            list_accounts,
            switch_account,
            restore_account,
            unlock,
            lock_app,
            set_space_active,
            logout_account,
            abandon_onboarding,
            export_recovery_phrase,
            reveal_recovery_phrase,
            prepare_vault_backup,
            get_account_id,
            get_autostart,
            set_autostart,
            take_pending_deep_link,
            reset_device,
            updater_check,
            updater_download,
            updater_install,
            engine::get_nodes,
            engine::notify_network_restored,
            engine::get_connection_diagnostics,
            engine::retry_node_connections,
            engine::get_operator_node,
            engine::set_operator_node,
            engine::get_operator_nodes,
            engine::set_operator_nodes,
            engine::resolve_operator_badges,
            engine::list_operator_directory,
            engine::add_node,
            engine::get_discovered_nodes,
            engine::set_nodes,
            engine::publish_identity,
            engine::get_publish_status,
            engine::add_contact,
            engine::list_contacts,
            engine::send_dm,
            engine::poll_messages,
            engine::get_conversation,
            engine::list_conversations,
            engine::social::publish_post_cmd,
            engine::fetch_timeline,
            engine::sync_notifications,
            engine::get_cached_timeline,
            engine::set_contact_verified,
            engine::social::my_posts,
            engine::social::get_cached_my_posts,
            engine::social::liked_posts,
            engine::social::fetch_public_timeline,
            engine::social::get_list_publicly,
            engine::social::set_list_publicly,
            engine::social::get_public_hide_replies,
            engine::social::set_public_hide_replies,
            engine::social::get_dm_open,
            engine::social::set_dm_open,
            engine::social::get_read_receipts,
            engine::social::set_read_receipts,
            engine::social::get_notify_os,
            engine::social::set_notify_os,
            engine::social::get_notify_body,
            engine::social::set_notify_body,
            engine::social::get_lock_mins,
            engine::social::set_lock_mins,
            engine::social::get_lock_on_close,
            engine::social::set_lock_on_close,
            engine::social::search_public,
            engine::social::reaction_counts,
            engine::extras::delete_post,
            engine::extras::withdraw_vote,
            engine::extras::list_followers,
            engine::extras::list_following,
            engine::extras::pin_post,
            engine::extras::set_profile_header,
            engine::extras::get_publish_follows,
            engine::extras::set_publish_follows,
            engine::extras::get_mutes,
            engine::extras::set_muted_words,
            engine::extras::mute_account,
            engine::extras::mute_thread,
            engine::extras::get_dm_disappear,
            engine::extras::set_dm_disappear,
            engine::extras::get_group_disappear,
            engine::extras::set_group_disappear,
            engine::extras::get_lists,
            engine::extras::create_list,
            engine::extras::rename_list,
            engine::extras::delete_list,
            engine::extras::set_list_member,
            engine::extras::list_timeline,
            engine::extras::suggest_accounts,
            engine::social::react_post,
            engine::social::vote_post,
            engine::social::toggle_bookmark,
            engine::social::list_bookmarks,
            engine::social::get_post,
            engine::social::get_replies,
            engine::social::fetch_user,
            engine::social::fetch_user_posts,
            engine::social::follow_account,
            engine::social::unfollow_account,
            engine::social::remove_contact,
            engine::social::list_notifications,
            engine::social::mark_notifications_read,
            engine::social::get_badges,
            engine::social::get_my_profile,
            engine::social::update_profile,
            engine::social::search,
            engine::media::upload_media,
            engine::media::get_media,
            engine::media::get_media_batch,
            engine::media::get_media_batch_meta,
            engine::media::get_media_nodes,
            engine::groups::group_members,
            engine::groups::remove_group_member,
            engine::groups::leave_group,
            engine::groups::list_group_invites,
            engine::groups::accept_group_invite,
            engine::groups::decline_group_invite,
            engine::spaces::space_seal_room_key,
            engine::spaces::space_open_room_key,
            engine::spaces::space_seal_room_key_for_link,
            engine::spaces::space_open_room_key_for_link,
            engine::devices::list_devices,
            engine::devices::rename_device,
            engine::devices::revoke_device,
            engine::devices::link_join_start,
            engine::devices::link_join_poll,
            engine::devices::link_join_finish,
            engine::devices::link_join_cancel,
            engine::devices::link_accept_start,
            engine::devices::link_accept_poll,
            engine::devices::link_accept_confirm,
            engine::devices::link_accept_cancel,
            engine::block_account,
            engine::get_invite_link,
            engine::unblock_account,
            engine::list_blocked,
            engine::get_comm_mode,
            engine::set_comm_mode,
            engine::get_tor_enabled,
            engine::get_tor_status,
            engine::set_tor_enabled,
            engine::restart_app,
            engine::verification_code_cmd,
            engine::create_group,
            engine::list_groups,
            engine::invite_to_group,
            engine::send_group_message,
            engine::get_group_messages,
            engine::mark_group_read,
            engine::mark_dm_read,
            engine::moderation::get_own_mod_list,
            engine::moderation::mod_list_add_target,
            engine::moderation::mod_list_add_targets,
            engine::moderation::mod_list_remove_target,
            engine::moderation::subscribe_mod_list,
            engine::moderation::unsubscribe_mod_list,
            engine::moderation::list_mod_list_subscriptions,
            engine::moderation::publish_mod_flag_cmd,
            engine::moderation::retract_mod_flag,
            engine::moderation::list_own_mod_flags,
            engine::moderation::get_moderation_policy,
            engine::moderation::set_moderation_policy,
            engine::moderation::list_blocked_pdq_hashes,
            engine::moderation::sync_mod_lists_now,
        ]
}

fn parse_seed_lines(seeds: &str) -> Vec<String> {
    seeds
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// 保存領域を読み込み、アプリの状態を用意する(Worker の起動時に 1 回)。
///
/// `isolated`: 公式シードを使わない(配信元ノードの `--web-isolated`。検証用)。
/// `seeds`: 配信元ノードや複数シードの候補(1 行 1 アドレス。分からなければ空)。
#[wasm_bindgen]
pub fn kamelio_start(isolated: bool, seeds: &str) -> Result<(), JsValue> {
    std::panic::set_hook(Box::new(|info| platform::console_error(&format!("kamelio: {info}"))));
    platform::configure(isolated, parse_seed_lines(seeds));
    platform::open_store().map_err(|e| JsValue::from_str(&e))?;
    if !tauri::manage(initial_app_state(PathBuf::from(DATA_DIR), Some(platform::InstanceLock))) {
        return Err(JsValue::from_str("already started"));
    }
    Ok(())
}

/// 起動後に配信元ノードの設定(公式シードを使わない isolated と、配信元・フォールバックの
/// シード候補)を更新する。起動時に `/kamelio-node.json` を取得できずフォールバックで
/// 起動した場合に、取得でき次第呼ばれる(エンジンは platform::extra_seeds / isolated_mode を都度読む)。
#[wasm_bindgen]
pub fn kamelio_configure_platform(isolated: bool, seeds: &str) {
    platform::configure(isolated, parse_seed_lines(seeds));
}

/// コマンドを実行する。成功なら結果の JSON、失敗なら理由の文字列を投げる。
#[wasm_bindgen]
pub fn kamelio_invoke(cmd: &str, args_json: &str) -> Result<String, JsValue> {
    let args: serde_json::Value = if args_json.trim().is_empty() {
        serde_json::Value::Object(Default::default())
    } else {
        serde_json::from_str(args_json).map_err(|e| JsValue::from_str(&format!("invalid args: {e}")))?
    };
    match handler()(cmd, &tauri::AppHandle, &args) {
        None => Err(JsValue::from_str(&format!("unknown command: {cmd}"))),
        Some(Ok(v)) => Ok(v.to_string()),
        Some(Err(e)) => Err(JsValue::from_str(&e)),
    }
}

/// 後回しにした処理(識別情報の再公開など)を実行する。応答を返した後に呼ぶ。
#[wasm_bindgen]
pub fn kamelio_run_deferred() {
    platform::run_deferred();
}

/// 後回しの処理がまだ残っているか(`kamelio_run_deferred` が 1 件ずつしか実行しないため)。
#[wasm_bindgen]
pub fn kamelio_has_deferred() -> bool {
    platform::has_deferred()
}

/// 復号済みメディアの平文をバイトのまま取り出す(get_media_batch_meta の後に呼ぶ)。
/// データ URL・JSON を経由せず 1 回の複製でフロントへ渡す。無ければ空。
#[wasm_bindgen]
pub fn kamelio_take_media(r: &str) -> Vec<u8> {
    use tauri::Manager;
    let state = tauri::AppHandle.state::<AppState>();
    engine::media::take_media_blob_remove_core(&state, r)
        .map(|(_, bytes)| bytes)
        .unwrap_or_default()
}

/// 用意した Vault バックアップの本体を取り出す(prepare_vault_backup の後に呼ぶ)。
/// データ URL・JSON を経由せずバイトのまま返す。無ければ空。
#[wasm_bindgen]
pub fn kamelio_take_vault_backup() -> Vec<u8> {
    use tauri::Manager;
    let state = tauri::AppHandle.state::<AppState>();
    take_vault_backup_core(&state)
}

/// ブラウザ版で Vault バックアップを復元する。成功時はアカウント ID(16 進)を返す。
#[wasm_bindgen]
pub fn kamelio_import_vault_backup(bytes: &[u8], password: &str) -> Result<String, JsValue> {
    use tauri::Manager;
    let state = tauri::AppHandle.state::<AppState>();
    import_vault_backup_core(&state, bytes, zeroize::Zeroizing::new(password.to_owned()))
        .map_err(JsValue::from)
}

/// 自動解除用ラップのために Vault 鍵マテリアルを取り出す(JSON を経由せずバイトで返す)。
/// 戻り値は vaultFile 長(u16 LE) || vaultFile バイト || マテリアル。
/// WASM 側のバッファは `Zeroizing` で返却直後にゼロ化する。
#[wasm_bindgen]
pub fn kamelio_export_unlock_wrap_material() -> Result<js_sys::Uint8Array, JsValue> {
    use tauri::Manager;
    let state = tauri::AppHandle.state::<AppState>();
    let (file, material) = export_unlock_wrap_material_core(&state).map_err(JsValue::from)?;
    let fb = file.as_bytes();
    if fb.len() > u16::MAX as usize {
        return Err(JsValue::from_str("vault file too long"));
    }
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(2 + fb.len() + material.len()));
    out.extend_from_slice(&(fb.len() as u16).to_le_bytes());
    out.extend_from_slice(fb);
    out.extend_from_slice(&material);
    Ok(js_sys::Uint8Array::from(out.as_slice()))
}

/// アクティブな Vault のファイル名を返す。
/// `require_unlocked` が true のときはアンロック中のみ返し、ロック中なら空文字。
#[wasm_bindgen]
pub fn kamelio_active_vault_file(require_unlocked: bool) -> String {
    use tauri::Manager;
    let state = tauri::AppHandle.state::<AppState>();
    active_vault_file_core(&state, require_unlocked).unwrap_or_default()
}

/// ラップを開いた Vault 鍵マテリアルでアンロックする(使用後は JS 側バッファもゼロ化すること)。
/// `material` は `js_sys::Uint8Array` で受け取り、WASM ヒープ上に未ゼロ化コピーを作らず
/// `Zeroizing<[u8; 61]>` へ直接写す。
/// `closed_at_ms` は JS の `Date.now()`(number / f64)を受け取る(`u64` だと wasm-bindgen が BigInt を要求するため)。
#[wasm_bindgen]
pub fn kamelio_unlock_with_vault_key(
    vault_file: &str,
    material: &js_sys::Uint8Array,
    closed_at_ms: f64,
) -> Result<bool, JsValue> {
    use tauri::Manager;
    if !closed_at_ms.is_finite() || closed_at_ms < 0.0 || closed_at_ms > (u64::MAX as f64) {
        return Err(JsValue::from_str("unlock failed"));
    }
    if material.length() != 61 {
        return Err(JsValue::from_str("unlock failed"));
    }
    let mut buf = zeroize::Zeroizing::new([0u8; 61]);
    material.copy_to(&mut buf[..]);
    let state = tauri::AppHandle.state::<AppState>();
    unlock_with_vault_key_material_core(&state, vault_file, &buf[..], closed_at_ms.trunc() as u64)
        .map_err(JsValue::from)
}

/// 復号だけを行う純粋な処理: JS がノードの GET 配信(`/obj/<sha256>`)で並列に集めた
/// 暗号文を、参照にもとづいて復号・検証する。ネットワーク・状態には触れない。
/// 検証(長さ・チャンク認証・平文ハッシュ・種類の一致)はエンジンの取得経路と同じ。
#[wasm_bindgen]
pub fn kamelio_decrypt_media(r: &str, ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
    engine::media::decrypt_media_ref_core(r, ciphertext)
        .map(|(_, bytes)| bytes)
        .map_err(JsValue::from)
}

