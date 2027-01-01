// kamelio Tauri ホスト(デスクトップ・Android)。
//
// 永続化規律(§15.7)をここに内包する: 状態を変更する操作は
// 「暗号化 → export_state → Vault 永続化 → ネットワーク送信」の順序を守る。
// UI 側にこの規律を守らせないことが設計の要点。
//
// アプリの状態とコマンドの本体は app.rs と engine/(ブラウザ版と共有)。

#[cfg(not(mobile))]
mod desktop_os;
mod engine;
mod platform;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod tor;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod updater;

use tauri::Manager;

include!("app.rs");

/// 自動ロックの世代。窓を隠すたび・再表示するたびに進め、世代の変わった
/// タイマは何もせずに終わる(隠し直しや再表示で古いタイマが残らない)。
#[cfg(not(mobile))]
static LOCK_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(not(mobile))]
fn cancel_autolock() {
    LOCK_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// 閉じるボタンで窓を隠したとき、設定の時間がたったら鍵をメモリから消す。
/// その前に開き直せばパスワードは要らない(鍵が残っている)。0 分はロックしない。
#[cfg(not(mobile))]
fn schedule_autolock(app: &tauri::AppHandle) {
    use std::sync::atomic::Ordering::SeqCst;
    let mins = {
        let state = app.state::<AppState>();
        state.app_data.lock().map(|d| d.lock_mins).unwrap_or(0)
    };
    if mins == 0 {
        return;
    }
    let gen = LOCK_GEN.fetch_add(1, SeqCst) + 1;
    let mut deadline = std::time::SystemTime::now()
        .checked_add(std::time::Duration::from_secs(mins.saturating_mul(60)))
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    let app = app.clone();
    platform::spawn("kamelio-autolock", move || loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        if LOCK_GEN.load(SeqCst) != gen {
            return; // 開き直した・隠し直したのでこのタイマは無効
        }
        let state = app.state::<AppState>();
        if state.space_active.load(SeqCst) {
            // 音声スペース参加中はロックせず、退出後に計時をやり直す。
            deadline = std::time::SystemTime::now()
                .checked_add(std::time::Duration::from_secs(mins.saturating_mul(60)))
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            continue;
        }
        if std::time::SystemTime::now() < deadline {
            continue;
        }
        lock_app_core(&state);
        use tauri::Emitter;
        let _ = app.emit("session_locked", ());
        return;
    });
}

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
        let truncate = std::fs::metadata(&path)
            .map(|m| m.len() > 1024 * 1024)
            .unwrap_or(false);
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

/// アプリを起動する(デスクトップは main.rs から、Android はモバイルの入口から)。
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[allow(unused_mut)]
    let builder = tauri::Builder::default();
    // 2 つ目の起動は新しい窓を作らず、隠れている既存の窓を開き直す
    // (閉じるボタンでトレイに隠れるので、アイコンからの起動や kamelio:// リンクがこれにあたる)。
    #[cfg(not(mobile))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
        cancel_autolock();
        if let Some(url) = desktop_os::extract_deep_link(&args) {
            if let Some(state) = app.try_state::<AppState>() {
                if let Ok(mut slot) = state.pending_deep_link.lock() {
                    *slot = Some(url.clone());
                }
            }
            use tauri::Emitter;
            let _ = app.emit("deep_link", url);
        }
        if let Some(w) = app.get_webview_window("main") {
            let _ = w.unminimize();
            let _ = w.show();
            let _ = w.set_focus();
        }
    }));
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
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
            // 専有と一時ファイルの掃除は ensure_single_instance がまとめて行う。
            let instance_lock = platform::acquire_instance_lock(&dir).ok();
            if instance_lock.is_some() {
                platform::remove_stale_temp_files(&dir, std::time::Duration::from_secs(600));
            }
            // アクティブな Vault の初期値: 前回のアクティブ → レジストリ先頭 → 既定名。
            let state = initial_app_state(dir, instance_lock);
            #[cfg(not(mobile))]
            let launch_args: Vec<String> = std::env::args().collect();
            #[cfg(not(mobile))]
            let initial_deep_link = desktop_os::extract_deep_link(&launch_args);
            #[cfg(not(mobile))]
            if let Some(ref url) = initial_deep_link {
                if let Ok(mut slot) = state.pending_deep_link.lock() {
                    *slot = Some(url.clone());
                }
            }
            app.manage(state);
            // 閉じるボタンは終了ではなくトレイに隠す(バックグラウンドで通知・同期を続けるため)。
            // 終了はトレイのメニューから行う。
            #[cfg(not(mobile))]
            {
                desktop_os::register_url_scheme();
                use tauri::menu::{MenuBuilder, MenuItemBuilder};
                use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
                let open = MenuItemBuilder::with_id("open", "開く").build(app)?;
                let quit = MenuItemBuilder::with_id("quit", "終了").build(app)?;
                let menu = MenuBuilder::new(app).items(&[&open, &quit]).build()?;
                let mut tray = TrayIconBuilder::new()
                    .menu(&menu)
                    .tooltip("kamelio")
                    // 左クリックはウィンドウを開く。メニューは右クリックから出す
                    // (既定のままだと左クリックでメニューも開いてしまう)。
                    .show_menu_on_left_click(false)
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            cancel_autolock();
                            if let Some(w) = tray.app_handle().get_webview_window("main") {
                                let _ = w.unminimize();
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                    })
                    .on_menu_event(|app, ev| match ev.id().as_ref() {
                        "open" => {
                            cancel_autolock();
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.unminimize();
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                        "quit" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let st = app.state::<AppState>();
                                desktop_os::save_current_window_state(&w, &st.vault_dir);
                            }
                            app.exit(0);
                        }
                        _ => {}
                    });
                if let Some(icon) = app.default_window_icon() {
                    tray = tray.icon(icon.clone());
                }
                let _tray = tray.build(app)?;
                if let Some(w) = app.get_webview_window("main") {
                    {
                        let st = app.state::<AppState>();
                        desktop_os::restore_window_state(&w, &st.vault_dir);
                    }
                    if desktop_os::launched_minimized(&launch_args) && initial_deep_link.is_none() {
                        let _ = w.hide();
                    }
                    let win = w.clone();
                    w.on_window_event(move |event| {
                        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                            api.prevent_close();
                            let state = win.state::<AppState>();
                            desktop_os::save_current_window_state(&win, &state.vault_dir);
                            let _ = win.hide();
                            if state
                                .app_data
                                .lock()
                                .map(|d| d.lock_on_close)
                                .unwrap_or(false)
                            {
                                cancel_autolock();
                                // このロック予約の世代。開き直しで cancel_autolock が
                                // 進めたらロックしない。スペース参加中は自動ロックと
                                // 同じく抑止し、退出後に通常のタイマーへ戻す。
                                let lock_gen =
                                    LOCK_GEN.load(std::sync::atomic::Ordering::SeqCst);
                                let app = win.app_handle().clone();
                                platform::spawn("kamelio-lock-on-close", move || {
                                    let state = app.state::<AppState>();
                                    if LOCK_GEN.load(std::sync::atomic::Ordering::SeqCst) != lock_gen {
                                        return;
                                    }
                                    if state
                                        .space_active
                                        .load(std::sync::atomic::Ordering::SeqCst)
                                    {
                                        schedule_autolock(&app);
                                        return;
                                    }
                                    lock_app_core(&state);
                                    use tauri::Emitter;
                                    let _ = app.emit("session_locked", ());
                                });
                            } else {
                                schedule_autolock(win.app_handle());
                            }
                        }
                    });
                }
            }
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
        ])
        .build(tauri::generate_context!())
        .expect("error while building kamelio")
        .run(|app, event| {
            #[cfg(not(mobile))]
            let save_on_exit = |app: &tauri::AppHandle| {
                if let Some(w) = app.get_webview_window("main") {
                    if let Some(st) = app.try_state::<AppState>() {
                        desktop_os::save_current_window_state(&w, &st.vault_dir);
                    }
                }
            };
            #[cfg(target_os = "macos")]
            match event {
                tauri::RunEvent::Opened { urls } => {
                    let args: Vec<String> = urls.into_iter().map(|u| u.to_string()).collect();
                    if let Some(url) = desktop_os::extract_deep_link(&args) {
                        cancel_autolock();
                        let state = app.state::<AppState>();
                        if let Ok(mut slot) = state.pending_deep_link.lock() {
                            *slot = Some(url.clone());
                        }
                        use tauri::Emitter;
                        let _ = app.emit("deep_link", url);
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.unminimize();
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                }
                // Dock アイコンからの再起動(Dock クリック)で隠れたウィンドウを開き直す。
                tauri::RunEvent::Reopen {
                    has_visible_windows: false,
                    ..
                } => {
                    cancel_autolock();
                    if let Some(w) = app.get_webview_window("main") {
                        let _ = w.unminimize();
                        let _ = w.show();
                        let _ = w.set_focus();
                    }
                }
                // Cmd+Q などメニューからの終了でもウィンドウ状態を保存する。
                tauri::RunEvent::ExitRequested { .. } => save_on_exit(app),
                _ => {}
            }
            #[cfg(all(not(target_os = "macos"), not(mobile)))]
            {
                if let tauri::RunEvent::ExitRequested { .. } = event {
                    save_on_exit(app);
                }
            }
            #[cfg(all(not(target_os = "macos"), mobile))]
            let _ = (app, event);
        });
}

#[cfg(test)]
mod handler_list_tests {
    /// `generate_handler![...]` に並べたコマンド名(パスの最後の部分)。
    fn command_names(src: &str) -> std::collections::BTreeSet<String> {
        let start =
            src.find("generate_handler![").expect("handler list") + "generate_handler![".len();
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
