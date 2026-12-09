//! ノードホスティング(アプリ自体をオニオンサービスのノードにする)。
//! デスクトップ・Android のみ(ブラウザ版はこのモジュールを含まない)。

use super::*;

/// ノードホスティング用の Tor 回路分離トークン(§10)。
/// アカウントとは無関係の固定値 — ホスティングという役割だけで分離する。
const HOSTING_ISOLATION: [u8; 32] = *b"kamelio-node-hosting-isolation!!";

fn set_hosting_status(state: &AppState, phase: HostingPhase, error: Option<&str>) {
    if let Ok(mut s) = state.hosting_status.lock() {
        s.phase = phase;
        s.error = error.map(str::to_owned);
        if phase == HostingPhase::Running {
            s.progress = 100;
        }
    }
}

/// ノードホスティングが有効なら、オニオンサービスを起動する(冪等)。
///
/// 起動は共有の Tor ランタイム上で行い、受付ループはランタイム内の
/// タスクとして動き続ける。停止は `stop_node_hosting`(トグルを切ると即時)。
fn ensure_node_hosting(state: &crate::AppState) {
    let enabled = state.app_data.lock().map(|d| d.node_hosting).unwrap_or(false);
    if !enabled {
        return;
    }
    if state
        .hosting_onion
        .lock()
        .map(|h| h.is_some())
        .unwrap_or(true)
    {
        return;
    }
    // 起動処理の重複を防ぐ(巡回と設定画面の操作が同時に来うる)。
    // ロックの順序は全体で hosting_service → hosting_status(デッドロック防止)。
    // 先に hosting_service だけを見て手放し、その後で hosting_status を取る。
    let already_running = state
        .hosting_service
        .lock()
        .map(|h| h.is_some())
        .unwrap_or(true);
    match state.hosting_status.lock() {
        Ok(mut s) => {
            if already_running
                || matches!(
                    s.phase,
                    HostingPhase::Bootstrapping | HostingPhase::Launching | HostingPhase::Running
                )
            {
                return;
            }
            s.phase = HostingPhase::Bootstrapping;
            s.error = None;
        }
        Err(_) => return,
    }
    // ノード本体(ジャーナルの再生は重いことがある)は Tor のロックを取る前に
    // 用意する(Tor 経由の送受信をその間止めないため)。
    let Some(server) = hosting_server(state) else {
        set_hosting_status(state, HostingPhase::Failed, Some("launch"));
        return;
    };
    // Tor ランタイムを確保(接続経路と共有。遅延ブートストラップ)。
    let mut guard = match state.tor.lock() {
        Ok(g) => g,
        Err(_) => {
            set_hosting_status(state, HostingPhase::Failed, Some("tor_bootstrap"));
            return;
        }
    };
    if guard.is_none() {
        // 進捗のコールバックは 'static なので、静的な器に書く(起動は同時に 1 つだけ)。
        // 共通の TOR_PHASE / TOR_PROGRESS も更新し、設定画面の Tor 状態表示と揃える。
        use std::sync::atomic::Ordering::SeqCst;
        HOSTING_PROGRESS.store(0, std::sync::atomic::Ordering::Relaxed);
        TOR_PROGRESS.store(0, SeqCst);
        TOR_PHASE.store(1, SeqCst);
        let r = kamelio_tor::tor::TorRuntime::bootstrap_with_progress(|pct| {
            let p = pct.min(100);
            HOSTING_PROGRESS.store(p, std::sync::atomic::Ordering::Relaxed);
            TOR_PROGRESS.store(p, SeqCst);
        });
        match r {
            Ok(rt) => {
                TOR_PROGRESS.store(100, SeqCst);
                TOR_PHASE.store(2, SeqCst);
                *guard = Some(std::sync::Arc::new(rt));
            }
            Err(_) => {
                TOR_PHASE.store(3, SeqCst);
                set_hosting_status(state, HostingPhase::Failed, Some("tor_bootstrap"));
                return;
            }
        }
    }
    set_hosting_status(state, HostingPhase::Launching, None);
    let rt = match guard.as_ref() {
        Some(r) => r,
        None => {
            set_hosting_status(state, HostingPhase::Failed, Some("tor_bootstrap"));
            return;
        }
    };
    // メールボックスノードを用意し、オニオンサービスの受付に接続する。
    // 保管内容は Vault と同じディレクトリのジャーナルに永続化され、アプリを
    // 閉じても次に開いたとき(期限内のものは)戻る。ノードは停止・再開を
    // またいで使い回す。ニックネームはインストール単位で一意な固定値 —
    // arti のキーストアに鍵が保持されるため、再起動後も同じアドレスになる。
    // Tor の準備中にオフにされていたら、公開(ディスクリプタの配布)をしない。
    if !state.app_data.lock().map(|d| d.node_hosting).unwrap_or(false) {
        drop(guard);
        set_hosting_status(state, HostingPhase::Idle, None);
        return;
    }
    // 停止直後の再開などで一時的に失敗しうるので、短い間隔で数回試す
    // (待つ間は Tor のロックを手放す)。
    let srv = std::sync::Arc::clone(&server);
    let mut launched = rt
        .launch_onion_service_stoppable("kamelio-app-node", move |stream| {
            let _ = srv.handle_stream(kamelio_net::NoTimeout(stream));
        })
        .ok();
    drop(guard);
    for _ in 0..2 {
        if launched.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
        let Ok(guard) = state.tor.lock() else {
            break;
        };
        let Some(rt) = guard.as_ref() else {
            break;
        };
        let srv = std::sync::Arc::clone(&server);
        launched = rt
            .launch_onion_service_stoppable("kamelio-app-node", move |stream| {
                let _ = srv.handle_stream(kamelio_net::NoTimeout(stream));
            })
            .ok();
    }
    let Some(svc) = launched else {
        set_hosting_status(state, HostingPhase::Failed, Some("launch"));
        return;
    };
    let onion = format!("{}:9393", svc.address());
    {
        // 有効か否かの確認から状態の確定までを hosting_service のロック下で行う。
        // stop_node_hosting も同じロックを取るので、確認と保存の間に無効化が
        // 割り込んで「設定はオフなのに動き続ける」ことは起きない。
        let Ok(mut slot) = state.hosting_service.lock() else {
            svc.stop();
            set_hosting_status(state, HostingPhase::Failed, Some("launch"));
            return;
        };
        let still_enabled = state.app_data.lock().map(|d| d.node_hosting).unwrap_or(false);
        if !still_enabled {
            drop(slot);
            svc.stop();
            set_hosting_status(state, HostingPhase::Idle, None);
            return;
        }
        *slot = Some(svc);
        if let Ok(mut h) = state.hosting_onion.lock() {
            *h = Some(onion.clone());
        }
        set_hosting_status(state, HostingPhase::Running, None);
    }
    remember_own_node(state, &onion);
    // 起動後に、購読中 ModList の現状態をノードの拒否リストへ反映する。
    crate::engine::moderation::apply_embedded_node_deny(state);
}

/// ノードの起動(ジャーナルの再生・Tor の準備・公開の再試行を含み、長くかかる)を
/// 別スレッドで行う。ポーリング(受信)を待たせない。起動処理の重複は
/// ensure_node_hosting 自身が状態で防ぐ。
pub(super) fn start_node_hosting_in_background(app: &tauri::AppHandle, state: &AppState) {
    let enabled = state.app_data.lock().map(|d| d.node_hosting).unwrap_or(false);
    let running = state.hosting_onion.lock().map(|h| h.is_some()).unwrap_or(true);
    let starting = state
        .hosting_status
        .lock()
        .map(|s| matches!(s.phase, HostingPhase::Bootstrapping | HostingPhase::Launching))
        .unwrap_or(true);
    if !enabled || running || starting {
        return;
    }
    let app = app.clone();
    crate::platform::spawn("kamelio-hosting-start", move || {
        use tauri::Manager;
        let state = app.state::<AppState>();
        ensure_node_hosting(&state);
    });
}

/// ホスティング用ノード(初回はジャーナルから復元して作る)。
fn hosting_server(state: &AppState) -> Option<std::sync::Arc<kamelio_net::server::NodeServer>> {
    let mut guard = state.hosting_server.lock().ok()?;
    if let Some(s) = guard.as_ref() {
        return Some(std::sync::Arc::clone(s));
    }
    let path = state.vault_dir.join(NODE_JOURNAL_FILE);
    let (node, persistent) = match kamelio_delivery::journal::open_node(&path, now()) {
        Ok(n) => (n, true),
        // 永続化先が使えなくても、ノードとしては動かす(保管はメモリのみ)。
        // その旨は status.persistent で画面に出す。
        Err(_) => (kamelio_delivery::MailboxNode::new(), false),
    };
    if let Ok(mut s) = state.hosting_status.lock() {
        s.persistent = persistent;
    }
    let server = std::sync::Arc::new(kamelio_net::server::NodeServer::new(node));
    // メモリだけの代替も、このアプリの実行中は使い回す(作り直すと、預かっていた
    // 暗号文がオン・オフのたびに消える)。ジャーナルは次のアプリ起動で開き直す。
    let _ = persistent;
    *guard = Some(std::sync::Arc::clone(&server));
    Some(server)
}

/// ホスティング用ノードの保管内容のジャーナル(Vault と同じディレクトリ)。
const NODE_JOURNAL_FILE: &str = "node-journal.bin";

/// 起動中のノードを止める(冪等)。
fn stop_node_hosting(state: &AppState) {
    // ensure_node_hosting と同じロックの下で、ハンドル・アドレス・状態をまとめて片付ける。
    let svc = {
        let Ok(mut slot) = state.hosting_service.lock() else {
            return;
        };
        let svc = slot.take();
        if let Ok(mut h) = state.hosting_onion.lock() {
            *h = None;
        }
        // 起動途中(Tor 接続中)なら、完了時に無効化を検出して止まる。
        if let Ok(mut s) = state.hosting_status.lock() {
            if !matches!(s.phase, HostingPhase::Bootstrapping | HostingPhase::Launching) {
                s.phase = HostingPhase::Idle;
                s.error = None;
            }
        }
        svc
    };
    // 停止は受付ループの終了を待つ(ブロックする)ので、ロックの外で行う。
    if let Some(svc) = svc {
        svc.stop();
    }
}

/// ホスティング中の自分のアドレスを Tor 分離回路で告知する。
///
/// これを clearnet でやるとホストの IP と onion アドレスが結びつき
/// オニオンサービスの匿名性が崩れる。告知は必ず Tor 経由で、かつ
/// アカウント用とは分離した回路で行う(§10)。
pub(super) fn gossip_own_node(state: &crate::AppState, targets: &[String]) {
    let onion = match state.hosting_onion.lock() {
        Ok(h) => match h.as_ref() {
            Some(o) => o.clone(),
            None => return,
        },
        Err(_) => return,
    };
    // 接続の間は Tor のロックを持たない(投稿・受信の Tor 接続を待たせない)。
    let rt = match state.tor.lock().map(|g| g.clone()) {
        Ok(Some(r)) => r,
        _ => return,
    };
    // 告知先は 2 つまで。Tor 経由なので clearnet ノードにも届く
    // (出口ノード経由になり、ホストの IP は見えない)。
    for addr in targets.iter().take(2) {
        let parsed = match NodeAddr::parse(addr) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if let Ok(stream) = rt.connect_isolated(&parsed, &HOSTING_ISOLATION) {
            let mut conn = NodeClient::over_stream(stream);
            let _ = conn.announce_nodes(std::slice::from_ref(&onion));
        }
    }
}

/// このアプリのノード(ホスティング)のピア一覧に公式シードを載せる。
///
/// アプリ埋め込みノードはゴシップしない(相手を確かめに行かない)ので、告知を受けても
/// 一覧(`ListNodes`)は空のままになる。そこで、全利用者に共通の公式シードだけを載せる。
/// 利用者ごとの発見ノードや接続の記録は載せない(その利用者が clearnet で告知する一覧と
/// .onion の一覧を照合されると、ホストの IP と onion アドレスが結びつく)。自分のアドレスは
/// 載せない。ノードをまだ作っていなければ何もしない(ホスティングを使わない利用者のために
/// ノードを作らない)。
pub(crate) fn vouch_hosted_peers(state: &crate::AppState, own: &[String]) {
    let server = match state.hosting_server.lock() {
        Ok(g) => match g.as_ref() {
            Some(s) => std::sync::Arc::clone(s),
            None => return,
        },
        Err(_) => return,
    };
    let node = server.node();
    let Ok(mut n) = node.lock() else { return };
    for a in own {
        n.exclude_peer(a);
    }
    n.add_trusted_peers(builtin_seeds(), now());
}

/// ホスティング用 Tor ブートストラップの進捗(0〜100)。
static HOSTING_PROGRESS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[tauri::command(async)]
pub fn get_node_hosting(state: tauri::State<crate::AppState>) -> NodeHostingInfo {
    let enabled = state.app_data.lock().map(|d| d.node_hosting).unwrap_or(false);
    let onion_addr = state.hosting_onion.lock().ok().and_then(|h| h.clone());
    let mut status = state
        .hosting_status
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default();
    if status.phase == HostingPhase::Bootstrapping {
        status.progress = HOSTING_PROGRESS.load(std::sync::atomic::Ordering::Relaxed);
    }
    NodeHostingInfo {
        enabled,
        onion_addr,
        status,
        supported: true,
    }
}

#[tauri::command(async)]
pub fn set_node_hosting(
    enabled: bool,
    app: tauri::AppHandle,
    state: tauri::State<crate::AppState>,
) -> Result<(), String> {
    let changed = with_app_data(&state, |d| {
        if d.node_hosting != enabled {
            d.node_hosting = enabled;
            true
        } else {
            false
        }
    })
    .map_err(|e| e.to_string())?;
    if changed {
        persist_vault(&state).map_err(|e| e.to_string())?;
    }
    // 無効化は即座にサービスを止める(受付をやめ、受付済みの接続も次の
    // 読み書きで終わる)。保管中のメッセージは端末に残り、再開時に受け渡しを続ける。
    if !enabled {
        stop_node_hosting(&state);
    }
    // 有効化は即座に始めるが、Tor の準備には数十秒〜数分かかるので別スレッドで
    // 進め、画面は get_node_hosting の status で進捗を表示する。
    if enabled {
        let spawned = crate::platform::spawn("kamelio-hosting-start", move || {
            use tauri::Manager;
            let state = app.state::<crate::AppState>();
            ensure_node_hosting(&state);
        });
        if !spawned {
            // スレッドを作れなければ次の巡回(ポーリング)で起動される。
            set_hosting_status(&state, HostingPhase::Idle, None);
        }
    }
    Ok(())
}

