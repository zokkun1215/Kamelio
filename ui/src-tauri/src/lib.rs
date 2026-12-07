// kamelio Tauri ホスト(デスクトップ・Android)。
//
// 永続化規律(§15.7)をここに内包する: 状態を変更する操作は
// 「暗号化 → export_state → Vault 永続化 → ネットワーク送信」の順序を守る。
// UI 側にこの規律を守らせないことが設計の要点。
//
// アプリの状態とコマンドの本体は app.rs と engine/(ブラウザ版と共有)。

mod engine;
mod platform;

use tauri::Manager;

include!("app.rs");

/// アプリを起動する(デスクトップは main.rs から、Android はモバイルの入口から)。
#[cfg_attr(mobile, tauri::mobile_entry_point)]
/// panic の内容をデータディレクトリの `crash.log` に追記する(既定の出力も残す)。
///
/// リリースは panic=abort で、GUI アプリの標準エラーはどこにも残らないため、これが無いと
/// 「落ちた」ことしか分からない(2026-12-07、Tor のブリッジの panic の調査で必要になった)。
/// 書くのは panic の文・場所・スレッド名・バックトレースだけ(秘密を含む値は panic の文に
/// 入れないこと)。ファイルは 1 MiB を超えたら書き直す。
fn install_crash_log(path: std::path::PathBuf) {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        use std::io::Write;
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let thread = std::thread::current();
        let msg = format!(
            "=== panic at unix {at} (kamelio {}) thread '{}'\n{info}\n{}\n",
            env!("CARGO_PKG_VERSION"),
            thread.name().unwrap_or("?"),
            std::backtrace::Backtrace::force_capture(),
        );
        let truncate = std::fs::metadata(&path).map(|m| m.len() > 1024 * 1024).unwrap_or(false);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(!truncate)
            .write(true)
            .truncate(truncate)
            .open(&path);
        if let Ok(mut f) = file {
            let _ = f.write_all(msg.as_bytes());
            let _ = f.flush();
        }
        default_hook(info);
    }));
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let dir = match std::env::var_os("KAMELIO_DATA_DIR").filter(|v| !v.is_empty()) {
                Some(d) => std::path::PathBuf::from(d),
                None => app
                    .path()
                    .app_data_dir()
                    .unwrap_or_else(|_| std::path::PathBuf::from(".")),
            };
            std::fs::create_dir_all(&dir).ok();
            install_crash_log(dir.join("crash.log"));
            // Android には Tor の既定の保存場所が無いので、アプリのデータ領域に置く。
            #[cfg(mobile)]
            kamelio_tor::tor::set_storage_root(dir.join("tor"));
            // 専有と一時ファイルの掃除は ensure_single_instance がまとめて行う。
            let instance_lock = platform::acquire_instance_lock(&dir).ok();
            if instance_lock.is_some() {
                platform::remove_stale_temp_files(&dir, std::time::Duration::from_secs(600));
            }
            // アクティブな Vault の初期値: 前回のアクティブ → レジストリ先頭 → 既定名。
            app.manage(initial_app_state(dir, instance_lock));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            create_account,
            finalize_account,
            list_accounts,
            switch_account,
            restore_account,
            unlock,
            lock_app,
            abandon_onboarding,
            export_recovery_phrase,
            reveal_recovery_phrase,
            get_account_id,
            reset_device,
            engine::get_nodes,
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
            engine::set_contact_verified,
            engine::social::my_posts,
            engine::social::liked_posts,
            engine::social::fetch_public_timeline,
            engine::social::get_list_publicly,
            engine::social::set_list_publicly,
            engine::social::search_public,
            engine::social::reaction_counts,
            engine::extras::delete_post,
            engine::extras::list_followers,
            engine::extras::list_following,
            engine::extras::pin_post,
            engine::extras::set_profile_header,
            engine::extras::get_mutes,
            engine::extras::set_muted_words,
            engine::extras::mute_account,
            engine::extras::get_lists,
            engine::extras::create_list,
            engine::extras::rename_list,
            engine::extras::delete_list,
            engine::extras::set_list_member,
            engine::extras::list_timeline,
            engine::extras::suggest_accounts,
            engine::social::react_post,
            engine::social::toggle_bookmark,
            engine::social::list_bookmarks,
            engine::social::get_post,
            engine::social::get_replies,
            engine::social::fetch_user,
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
            engine::groups::group_members,
            engine::groups::remove_group_member,
            engine::groups::leave_group,
            engine::devices::list_devices,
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
            engine::verification_code_cmd,
            engine::create_group,
            engine::list_groups,
            engine::invite_to_group,
            engine::send_group_message,
            engine::get_group_messages,
            engine::hosting::set_node_hosting,
            engine::hosting::get_node_hosting,
        ])
        .run(tauri::generate_context!())
        .expect("error while running kamelio");
}

#[cfg(test)]
mod handler_list_tests {
    /// `generate_handler![...]` に並べたコマンド名(パスの最後の部分)。
    fn command_names(src: &str) -> std::collections::BTreeSet<String> {
        let start = src.find("generate_handler![").expect("handler list") + "generate_handler![".len();
        let end = start + src[start..].find(']').expect("handler list end");
        src[start..end]
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.rsplit("::").next().unwrap_or(s).to_owned())
            .collect()
    }

    /// デスクトップ・Android とブラウザ版は同じコマンドを持つ(片方への追加漏れを防ぐ)。
    #[test]
    fn web_handler_lists_the_same_commands() {
        let native = command_names(include_str!("lib.rs"));
        let web = command_names(include_str!("../../src-web/src/lib.rs"));
        assert!(native.len() > 50);
        assert_eq!(native, web);
    }
}
