// kamelio アプリの状態とアカウント管理(デスクトップ・Android・ブラウザ版で共有)。
//
// lib.rs(Tauri)と ui/src-web(ブラウザ版の WebAssembly)がこのファイルを
// クレートの直下に include! する。ファイル・時刻・スレッド・通信は `platform` を通す。
//
// 永続化規律(§15.7)をここに内包する: 状態を変更する操作は
// 「暗号化 → export_state → Vault 永続化 → ネットワーク送信」の順序を守る。
// UI 側にこの規律を守らせないことが設計の要点。

use kamelio_client::Client;
use kamelio_core::account::{Account, NewAccount};
use kamelio_core::recovery::RecoveryPhrase;
use kamelio_core::vault::{Vault, VaultKey};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// アプリ全体の状態。クライアントはロック中は None。
struct AppState {
    /// アンロック済みのクライアント。
    client: Mutex<Option<Client>>,
    /// スナップショット export に必要なエントロピー(ロック中は破棄)。
    entropy: Mutex<Option<Zeroizing<[u8; 32]>>>,
    /// Vault シール用パスワード(ロック中は破棄)。
    password: Mutex<Option<Zeroizing<String>>>,
    /// Argon2id で導出済みの Vault マスター鍵(ロック中は破棄)。
    /// 書き込みごとに新しい write_salt と HKDF で独立した暗号鍵を導出するため、
    /// 保存のたびに Argon2id を再実行せずに §12.4 の鍵一意性を保てる。
    vault_key: Mutex<Option<VaultKey>>,
    /// オンボーディング途中の新規アカウント(パスワード確定前)。
    pending: Mutex<Option<NewAccount>>,
    /// アプリデータ(ノード設定・連絡先・メッセージ履歴)。
    /// Vault 内にクライアント状態と一緒に暗号化して保存する。
    app_data: Mutex<engine::AppData>,
    /// Vault 書き出しの直列化。export から rename までを保持し、古いスナップショット
    /// が後から rename されて新しい状態を上書きする(ラチェット巻き戻し)のを防ぐ。
    persist_lock: Mutex<()>,
    /// 単一インスタンスの保証。Vault と同じディレクトリのロックファイルに対する
    /// OS の排他ロック(プロセス終了で自動解放)。取れなかった(別インスタンスが
    /// 起動中)場合は None で、Vault に触れるコマンドはすべて拒否する。
    /// 2 つのプロセスが同じ Vault を読み書きすると、後から保存した側が他方の
    /// 新しいラチェット状態を上書きし、メッセージ鍵・ノンスが再利用される。
    instance_lock: Mutex<Option<platform::InstanceLock>>,
    /// アカウント状態(client / app_data)を差し替えるたびに増える世代番号。
    /// 差し替えは persist_lock の下で、client を書き換える前に増やす。長い処理
    /// (識別情報の公開など)は開始時の値と照合し、途中で別アカウントに
    /// 切り替わっていたら中断する(別アカウントの鍵で署名・保存しない)。
    session_gen: std::sync::atomic::AtomicU64,
    /// 音声スペースに参加中か(デスクトップのトレイ自動ロックを抑止する)。
    space_active: std::sync::atomic::AtomicBool,
    /// 識別情報の公開を直列化する(手動と自動再公開の競合で古い内容が勝たないように)。
    publish_lock: Mutex<()>,
    /// アクティブなアカウントの Vault パス。切り替えで変わる。
    vault_path: Mutex<PathBuf>,
    /// Vault を置くディレクトリ(不変)。インスタンスロック・シード・
    /// アカウントレジストリはここを使う。
    vault_dir: PathBuf,
    /// 復号済み画像の一時キャッシュ(参照, 平文バイトと種類)。ロック・切り替えで捨てる。
    media_cache: Mutex<std::collections::VecDeque<(String, engine::media::MediaBlob)>>,
    /// ネットワークから直接取った投稿(ユーザーページ・返信先など)の一時キャッシュ。
    foreign_posts: Mutex<std::collections::VecDeque<engine::CachedPost>>,
    /// 自分のプロフィール用にノードから取得した過去投稿の一時キャッシュ
    /// (セッション世代, 取得時刻, 投稿)。ローカルのタイムラインキャッシュから
    /// 押し出された古い自分の投稿もプロフィールで見返せるようにする。ロック・
    /// アカウント切り替えで捨てる。
    own_profile_cache: Mutex<Option<engine::social::OwnProfileCacheEntry>>,
    /// 「みんなの投稿」で署名検証済み(LISTED_VISIBILITY)の投稿キャッシュ(56 バイトキー → (挿入順, CachedPost))。
    /// 投稿オブジェクトは不変なので、再取得・ML-DSA 署名検証を繰り返さない(引退端末の連番制限は毎回照合)。
    listed_post_cache: Mutex<std::collections::HashMap<[u8; 56], (u64, engine::CachedPost)>>,
    /// 端末リンク(新しい端末の側)の進行中の状態。
    link_join: Mutex<Option<engine::devices::JoinState>>,
    /// 端末リンク(既存の端末の側)の進行中の状態。
    link_accept: Mutex<Option<engine::devices::AcceptState>>,
    /// ルート検証鍵の一時キャッシュ(アカウント ID → 鍵。SHA-256 自己証明で不変)。
    root_vk_cache: Mutex<std::collections::HashMap<[u8; 32], kamelio_core::hybrid::HybridVerifyingKey>>,
    /// 端末リストの短期キャッシュ(アカウント ID → (取得時刻, DeviceList))。
    device_list_cache: Mutex<std::collections::HashMap<[u8; 32], (u64, kamelio_core::objects::DeviceList)>>,
    /// 全ノードで端末リストを取得できなかったアカウントの短期記憶
    /// (アカウント ID → 最後に失敗を記録した時刻)。拒否されたアカウント等への
    /// 通知検証が同じ相手へ何度も問い合わせないようにする。
    missing_device_lists: Mutex<std::collections::HashMap<[u8; 32], u64>>,
    /// ノード運営者の検証結果キャッシュ(アカウント 16 進 → 状態)。公開情報のみ。
    operator_cache: Mutex<std::collections::HashMap<String, engine::OperatorAccountStatus>>,
    /// 自ノードアドレスのファイル読み込みキャッシュ(`own-node.txt`)。
    own_node_cache: Mutex<Option<Vec<String>>>,
    /// 内容から一意に不正と決まる ModFlag の鍵(セッション内だけ)。
    /// 不変オブジェクトなので、同じ鍵を同期のたびに検証し直す必要はない。
    mod_flag_bad_keys: Mutex<std::collections::HashSet<Vec<u8>>>,
    /// 特定ノードが内容アドレスに合わない bytes を返した ModFlag の鍵
    /// (ノードアドレス → 鍵。同じノードへの再取得だけを止める)。
    mod_flag_node_bad_keys: Mutex<std::collections::HashMap<String, std::collections::HashSet<Vec<u8>>>>,
    /// 現在の端末リスト文脈では検証できない ModFlag(鍵, 端末リスト版)。
    /// 端末リストが更新されれば版が変わるため、そのときだけ再検証する。
    mod_flag_context_bad_keys: Mutex<std::collections::HashMap<Vec<u8>, u64>>,
    /// まだフロントへ渡していない OS 通知の元になるアプリ内通知。
    /// 表示文は取り出す時点の設定で組み立てる。
    os_notifs: Mutex<Vec<engine::Notif>>,
    /// OS 通知化済みのアプリ内通知(同じ通知の更新は id・時刻・本文の組で区別する)。
    os_notif_seen: Mutex<Vec<(String, u64, String)>>,
    /// 最後に Vault をアンロックした UNIX 秒(起動直後の追いつき同期で OS 通知が連発するのを抑止する)。
    unlocked_at: std::sync::atomic::AtomicU64,
    /// 起動時またはロック中に受け取った `kamelio://` ディープリンク(アンロック後にフロントが取得して遷移する)。
    pending_deep_link: Mutex<Option<String>>,
    /// エクスポート待ちの Vault バックアップ(ブラウザ版のバイナリ側路用。取り出したら消える)。
    vault_backup_cache: Mutex<Option<Vec<u8>>>,
    /// 保留バッファ満杯(PendingFull)で前回 ack を見送った封筒 ID(→ (記録時刻, 試行回数))。
    /// 同じ内容の封筒は複数ノードに重複して置かれるため、poll 側で ID ごとに 1 回だけ処理し、
    /// 猶予も ID 単位で数える。上限回数で再復号せず ack する。ロック・切り替えで破棄する。
    deferred_envelopes: Mutex<std::collections::HashMap<[u8; 32], (u64, u8)>>,
    /// 1 poll の復号上限で後回しにした封筒 ID の優先キュー(→ (記録時刻, 優先順))。
    /// 古い順に次の poll から先に処理する(新しい預け入れに割り込まれ続けない)。
    budget_deferred: Mutex<std::collections::HashMap<[u8; 32], (u64, u64)>>,
}

/// 検証用の分離モード(デスクトップ: 環境変数 `KAMELIO_DATA_DIR`、ブラウザ版: 配信元
/// ノードの `--web-isolated`)。このモードでは公式シードを使わない(開発中の検証で
/// 公式ノードを汚さない。接続先は seeds.txt・配信元ノード・手動設定のノードだけ)。
pub(crate) fn isolated_mode() -> bool {
    platform::isolated_mode()
}

impl AppState {
    /// 空の(ロック中の)状態を作る。
    fn new(vault_dir: PathBuf, vault_path: PathBuf, instance_lock: Option<platform::InstanceLock>) -> Self {
        AppState {
            client: Mutex::new(None),
            entropy: Mutex::new(None),
            password: Mutex::new(None),
            vault_key: Mutex::new(None),
            pending: Mutex::new(None),
            persist_lock: Mutex::new(()),
            app_data: Mutex::new(engine::AppData::new()),
            instance_lock: Mutex::new(instance_lock),
            session_gen: std::sync::atomic::AtomicU64::new(0),
            space_active: std::sync::atomic::AtomicBool::new(false),
            publish_lock: Mutex::new(()),
            vault_path: Mutex::new(vault_path),
            vault_dir,
            media_cache: Mutex::new(std::collections::VecDeque::new()),
            foreign_posts: Mutex::new(std::collections::VecDeque::new()),
            own_profile_cache: Mutex::new(None),
            listed_post_cache: Mutex::new(std::collections::HashMap::new()),
            link_join: Mutex::new(None),
            link_accept: Mutex::new(None),
            root_vk_cache: Mutex::new(std::collections::HashMap::new()),
            device_list_cache: Mutex::new(std::collections::HashMap::new()),
            missing_device_lists: Mutex::new(std::collections::HashMap::new()),
            operator_cache: Mutex::new(std::collections::HashMap::new()),
            own_node_cache: Mutex::new(None),
            mod_flag_bad_keys: Mutex::new(std::collections::HashSet::new()),
            mod_flag_node_bad_keys: Mutex::new(std::collections::HashMap::new()),
            mod_flag_context_bad_keys: Mutex::new(std::collections::HashMap::new()),
            os_notifs: Mutex::new(Vec::new()),
            os_notif_seen: Mutex::new(Vec::new()),
            unlocked_at: std::sync::atomic::AtomicU64::new(0),
            pending_deep_link: Mutex::new(None),
            vault_backup_cache: Mutex::new(None),
            deferred_envelopes: Mutex::new(std::collections::HashMap::new()),
            budget_deferred: Mutex::new(std::collections::HashMap::new()),
        }
    }
}

/// 起動時の状態: アクティブな Vault は 前回のアクティブ → レジストリ先頭 → 既定名。
fn initial_app_state(dir: PathBuf, instance_lock: Option<platform::InstanceLock>) -> AppState {
    let initial_vault = {
        let entries = read_registry(&dir);
        let active = read_active_file(&dir).filter(|f| entries.iter().any(|e| &e.file == f));
        let chosen = active
            .or_else(|| entries.first().map(|e| e.file.clone()))
            .unwrap_or_else(|| "kamelio-vault.bin".to_string());
        dir.join(chosen)
    };
    AppState::new(dir, initial_vault, instance_lock)
}

/// ロック・アカウント切り替えのたびにスペース参加状態を解除する。
fn clear_session_caches(state: &AppState) {
    state
        .space_active
        .store(false, std::sync::atomic::Ordering::SeqCst);
    if let Ok(mut c) = state.media_cache.lock() {
        c.clear();
    }
    if let Ok(mut f) = state.foreign_posts.lock() {
        f.clear();
    }
    if let Ok(mut c) = state.own_profile_cache.lock() {
        *c = None;
    }
    if let Ok(mut l) = state.listed_post_cache.lock() {
        l.clear();
    }
    if let Ok(mut a) = state.link_accept.lock() {
        *a = None;
    }
    // 参加側の JoinState にも端末鍵・転送チャネル・受信済みなら復号済みの
    // アカウント秘密が残る。ロックでメモリの秘密を消す意味を保つため、
    // 進行中のリンクは捨ててロック解除後に最初からやり直させる。
    if let Ok(mut j) = state.link_join.lock() {
        *j = None;
    }
    if let Ok(mut r) = state.root_vk_cache.lock() {
        r.clear();
    }
    if let Ok(mut dl) = state.device_list_cache.lock() {
        dl.clear();
    }
    if let Ok(mut miss) = state.missing_device_lists.lock() {
        miss.clear();
    }
    if let Ok(mut bad) = state.mod_flag_bad_keys.lock() {
        bad.clear();
    }
    if let Ok(mut bad) = state.mod_flag_node_bad_keys.lock() {
        bad.clear();
    }
    if let Ok(mut bad) = state.mod_flag_context_bad_keys.lock() {
        bad.clear();
    }
    // 表示名の一時記憶は viewer(見ているアカウント)ごとに分かれている。
    // 切り替え・ロックで消すのは現在のアカウントの分だけにし、並行して動く
    // 別の AppState(テスト)や他のアカウントの記憶まで消さない。
    let viewer_hex = state.client.lock().ok().and_then(|c| {
        c.as_ref().map(|client| {
            client
                .account()
                .account_id()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        })
    });
    if let Some(viewer_hex) = viewer_hex {
        engine::extras::forget_identities(&viewer_hex);
        engine::clear_pending_reads_for_viewer(&viewer_hex);
    }
    // OS 通知の待ち行列と表示済み記録には復号済み本文の抜粋が残りうる。
    // ロック・アカウント切り替えで破棄し、起動猶予タイマーも戻す。
    if let Ok(mut q) = state.os_notifs.lock() {
        q.clear();
    }
    if let Ok(mut seen) = state.os_notif_seen.lock() {
        seen.clear();
    }
    if let Ok(mut backup) = state.vault_backup_cache.lock() {
        *backup = None;
    }
    if let Ok(mut deferred) = state.deferred_envelopes.lock() {
        deferred.clear();
    }
    if let Ok(mut budget) = state.budget_deferred.lock() {
        budget.clear();
    }
    if let Ok(mut op) = state.operator_cache.lock() {
        op.clear();
    }
    // ロック・アカウント切り替え・端末変更で Tor のバックグラウンド通信も止める。
    // 新しいアカウントで Tor が有効なら、アンロード後に改めて起動する。
    #[cfg(not(any(kamelio_web, target_os = "android", target_os = "ios")))]
    crate::updater::clear_pending();
    crate::platform::tor_stop();
    state
        .unlocked_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
}

/// アクティブな Vault のパスを返す。
fn active_vault_path(state: &AppState) -> PathBuf {
    state
        .vault_path
        .lock()
        .map(|p| p.clone())
        .unwrap_or_else(|_| state.vault_dir.join("kamelio-vault.bin"))
}

// --- アカウントレジストリ(複数アカウントの管理) ---
//
// Vault ディレクトリの accounts.json に、追加済みアカウントの Vault ファイル名と
// アカウント ID を記録する。秘密ではない(ファイル名と公開 ID)ので平文でよい。
// account はパスワードなしでは Vault から分からないため、未作成時は空で、
// アンロック成功時に埋める。

#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct AccountEntry {
    file: String,
    #[serde(default)]
    account: String,
    /// 表示名(公開プロフィール由来。あくまで一覧の見出しで、公開情報なので平文でよい)。
    #[serde(default)]
    name: String,
}

fn registry_path(dir: &std::path::Path) -> PathBuf {
    dir.join("accounts.json")
}

/// レジストリを読む。無ければディレクトリ内の kamelio-vault*.bin を走査して
/// 足場を作る(レガシーの単一 Vault 運用からの移行)。
fn read_registry(dir: &std::path::Path) -> Vec<AccountEntry> {
    if let Ok(body) = platform::read_to_string(&registry_path(dir)) {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&body) {
            if let Some(arr) = parsed.get("accounts").and_then(|a| a.as_array()) {
                let out: Vec<AccountEntry> = arr
                    .iter()
                    .filter_map(|e| {
                        let file = e.get("file")?.as_str()?.to_string();
                        // パストラバーサル防止: ファイル名のみ許可。
                        if file.contains('/') || file.contains('\\') || file.contains("..") {
                            return None;
                        }
                        Some(AccountEntry {
                            file,
                            account: e
                                .get("account")
                                .and_then(|a| a.as_str())
                                .unwrap_or("")
                                .to_string(),
                            name: e
                                .get("name")
                                .and_then(|a| a.as_str())
                                .unwrap_or("")
                                .to_string(),
                        })
                    })
                    .collect();
                if !out.is_empty() {
                    return out;
                }
            }
        }
    }
    // フォールバック: ディレクトリ走査。
    let mut out = Vec::new();
    for name in platform::list_dir_names(dir) {
        if name.starts_with("kamelio-vault") && name.ends_with(".bin") {
            out.push(AccountEntry {
                file: name,
                account: String::new(),
                name: String::new(),
            });
        }
    }
    out.sort_by(|a, b| a.file.cmp(&b.file));
    out
}

fn write_registry(dir: &std::path::Path, entries: &[AccountEntry]) {
    let arr: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| serde_json::json!({"file": e.file, "account": e.account, "name": e.name}))
        .collect();
    let body = serde_json::json!({"accounts": arr}).to_string();
    // 秘密ではないので原子性は簡易でよい(壊れても走査で復旧できる)。
    let _ = platform::write(&registry_path(dir), body.as_bytes());
}

/// 最後にアクティブだった Vault のファイル名を記憶する。
fn write_active_file(dir: &std::path::Path, file: &str) {
    let _ = platform::write(&dir.join("active-account"), file.as_bytes());
}

fn read_active_file(dir: &std::path::Path) -> Option<String> {
    let f = platform::read_to_string(&dir.join("active-account")).ok()?;
    let f = f.trim().to_string();
    if f.is_empty() || f.contains('/') || f.contains('\\') || f.contains("..") {
        return None;
    }
    Some(f)
}

/// レジストリに登録する(既存なら account を埋める)。name は Vault から確かめた
/// 表示名で、変わっていれば更新する(開けたときの実態がつねに正しい)。
fn register_account(dir: &std::path::Path, file: &str, account: &str, name: &str) {
    let mut entries = read_registry(dir);
    if let Some(e) = entries.iter_mut().find(|e| e.file == file) {
        if !account.is_empty() {
            e.account = account.to_string();
        }
        if e.name != name {
            e.name = name.to_string();
        }
    } else {
        entries.push(AccountEntry {
            file: file.to_string(),
            account: account.to_string(),
            name: name.to_string(),
        });
    }
    write_registry(dir, &entries);
}

/// アクティブな Vault の表示名をレジストリに反映する(プロフィール更新時に呼ぶ)。
/// ロックの成否に関わらず見出しを実態に合わせる。公開情報で秘密ではない。
pub(crate) fn sync_registry_name(state: &AppState, name: &str) {
    let file = match active_vault_path(state).file_name().and_then(|f| f.to_str()) {
        Some(f) => f.to_string(),
        None => return,
    };
    let mut entries = read_registry(&state.vault_dir);
    if let Some(e) = entries.iter_mut().find(|e| e.file == file) {
        if e.name != name {
            e.name = name.to_string();
            write_registry(&state.vault_dir, &entries);
        }
    }
}

/// Vault を専有していることを確認する。まだ専有していなければ(起動時に別
/// インスタンスがいた・I/O エラーだった)ここで取り直す。別インスタンスが使用中なら
/// "already running"、それ以外の失敗は "lock unavailable" で拒否する。
fn ensure_single_instance(state: &AppState) -> Result<(), String> {
    let mut held = state.instance_lock.lock().map_err(|_| "lock poisoned")?;
    if held.is_some() {
        return Ok(());
    }
    let dir = state.vault_dir.clone();
    let f = platform::acquire_instance_lock(&dir)?;
    // 専有できたときだけ、前回の書き込み途中の一時ファイルを掃除する。
    platform::remove_stale_temp_files(&dir, std::time::Duration::from_secs(600));
    *held = Some(f);
    Ok(())
}

#[derive(Serialize)]
struct Status {
    onboarded: bool,
    unlocked: bool,
}

/// 自動更新のメタデータ(JS へ返す)。スロットに保持した Update は Rust 側だけに置く。
#[derive(Clone, serde::Serialize)]
pub(crate) struct UpdateMetadata {
    pub version: String,
    pub body: Option<String>,
    pub date: Option<String>,
}

#[cfg(not(any(kamelio_web, target_os = "android", target_os = "ios")))]
#[tauri::command]
async fn updater_check(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<Option<UpdateMetadata>, String> {
    crate::updater::check(&app, &state).await
}

#[cfg(not(any(kamelio_web, target_os = "android", target_os = "ios")))]
#[tauri::command]
async fn updater_download(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    crate::updater::download(&app, &state).await
}

#[cfg(not(any(kamelio_web, target_os = "android", target_os = "ios")))]
#[tauri::command(async)]
fn updater_install(state: tauri::State<AppState>) -> Result<(), String> {
    crate::updater::install(&state)
}

#[cfg(any(kamelio_web, target_os = "android", target_os = "ios"))]
#[tauri::command]
fn updater_check() -> Result<Option<UpdateMetadata>, String> {
    Err("update not supported".into())
}

#[cfg(any(kamelio_web, target_os = "android", target_os = "ios"))]
#[tauri::command]
fn updater_download() -> Result<(), String> {
    Err("update not supported".into())
}

#[cfg(any(kamelio_web, target_os = "android", target_os = "ios"))]
#[tauri::command]
fn updater_install() -> Result<(), String> {
    Err("update not supported".into())
}

pub(crate) fn now() -> u64 {
    platform::now_secs()
}

/// Vault マスター鍵を導出する。テストでは Argon2id のメモリを小さくする(本番は既定のパラメータ)。
fn derive_vault_key(password: &[u8]) -> Result<VaultKey, String> {
    #[cfg(test)]
    let key = VaultKey::derive(
        password,
        &kamelio_crypto::password::Argon2idParams { m_cost_kib: 1024, t_cost: 1, p_cost: 1 },
    );
    #[cfg(not(test))]
    let key = VaultKey::derive_default(password);
    key.map_err(|_| "seal failed".to_string())
}

/// 現在のクライアント状態を Vault に書き出す(§24.4)。
/// 永続化規律: ネットワーク送信は必ずこの成功後に行うこと。
/// 書き出しは `persist_lock` で直列化され、後に export した状態が必ず後に書かれる。
#[cfg(test)]
pub(crate) fn persist_vault(state: &AppState) -> Result<(), String> {
    ensure_single_instance(state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    persist_vault_locked(state)
}

/// アカウント状態の差し替えを記録する(persist_lock を保持したまま、client を
/// 書き換える前に呼ぶこと)。
pub(crate) fn bump_session(state: &AppState) {
    state
        .session_gen
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// `persist_vault` の本体。呼び出し側が persist_lock を保持していること。
pub(crate) fn persist_vault_locked(state: &AppState) -> Result<(), String> {
    // スナップショットの取得だけを client ロック下で行い、シール(cached VaultKey +
    // HKDF/AEAD、未キャッシュ時のみ Argon2id)と書き出しの間は client ロックを手放す。
    // 書き出し順は persist_lock が保証する。
    // app_data の実サイズを先に確定し、スナップショット上限を Vault の残り容量へ
    // 合わせる(app_data が小さければ旧版の 8 MiB 超スナップショットも保存できる)。
    if state.client.lock().map_err(|_| "lock poisoned")?.is_none() {
        return Err("locked".into());
    }
    // ポイズン時に空の app_data で Vault を上書きして設定・履歴を失わないよう、
    // 他のロックと同じく失敗として伝播させる。
    let app_bytes = state
        .app_data
        .lock()
        .map(|mut d| {
            // 履歴が増えて Vault に収まらなくなる前に、古いものから間引く
            // (書けない・読めない Vault に陥らないように)。エンコード結果も再利用する。
            engine::enforce_cbor_budget(&mut d)
        })
        .map_err(|_| "lock poisoned")?;
    let snapshot_limit = kamelio_core::vault::MAX_PAYLOAD_LEN
        .saturating_sub(app_bytes.len())
        .saturating_sub(4096);
    let (snapshot, password, cached_key) = {
        let c = state.client.lock().map_err(|_| "lock poisoned")?;
        let e = state.entropy.lock().map_err(|_| "lock poisoned")?;
        let p = state.password.lock().map_err(|_| "lock poisoned")?;
        let k = state.vault_key.lock().map_err(|_| "lock poisoned")?;
        match (c.as_ref(), e.as_ref()) {
            (Some(client), Some(entropy)) => (
                client
                    .export_state_with_limit(entropy, snapshot_limit)
                    .map_err(|_| "export failed")?,
                p.clone(),
                k.clone(),
            ),
            _ => return Err("locked".into()),
        }
    };
    let envelope = engine::wrap_envelope(&snapshot, &app_bytes);
    let key = match cached_key {
        Some(k) => k,
        None => {
            let password = password.ok_or("locked")?;
            let k = derive_vault_key(password.as_bytes())?;
            if let Ok(mut slot) = state.vault_key.lock() {
                *slot = Some(k.clone());
            }
            k
        }
    };
    let data = Vault::seal_with_key(&key, &envelope).map_err(|_| "seal failed".to_string())?;
    let started = now();
    platform::write_durable(&active_vault_path(state), &data)?;
    engine::collect_os_notifications(state, started.saturating_sub(30));
    Ok(())
}

/// クライアント状態を export → シール → 原子的に書き出す。
/// 呼び出し側は `persist_lock` を保持していること。
fn seal_and_write(
    client: &Client,
    entropy: &[u8; 32],
    password: &str,
    app_data: &engine::AppData,
    path: &std::path::Path,
) -> Result<VaultKey, String> {
    let app_bytes = engine::app_data_to_cbor(app_data);
    let snapshot_limit = kamelio_core::vault::MAX_PAYLOAD_LEN
        .saturating_sub(app_bytes.len())
        .saturating_sub(4096);
    let snapshot = client
        .export_state_with_limit(entropy, snapshot_limit)
        .map_err(|_| "export failed")?;
    let envelope = engine::wrap_envelope(&snapshot, &app_bytes);
    let key = derive_vault_key(password.as_bytes())?;
    let data = Vault::seal_with_key(&key, &envelope).map_err(|_| "seal failed".to_string())?;
    platform::write_durable(path, &data)?;
    Ok(key)
}

/// スナップショット内の entropy を取り出す(export に再利用)。
fn extract_entropy(snapshot: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    // スナップショットは Vault 上限(16 MiB)まで大きくなりうるので、CBOR の
    // 既定上限(4 MiB)ではなくスナップショット上限で読む。値ツリーはゼロ化する。
    let v = kamelio_cbor::decode_secret_with_limits(
        snapshot,
        kamelio_client::snapshot::MAX_SNAPSHOT_LEN,
        kamelio_cbor::DEFAULT_MAX_DEPTH,
    )
    .map_err(|_| "bad snapshot cbor")?;
    let b = v.get_bytes("entropy").ok_or("no entropy")?;
    if b.len() != 32 {
        return Err("bad entropy len".into());
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(b);
    Ok(out)
}

// --- Tauri コマンド ---

#[tauri::command(async)]
fn get_status(state: tauri::State<AppState>) -> Result<Status, String> {
    ensure_single_instance(&state)?;
    let unlocked = state.client.lock().map(|c| c.is_some()).unwrap_or(false);
    Ok(Status {
        onboarded: !read_registry(&state.vault_dir).is_empty(),
        unlocked,
    })
}

// 重い処理(鍵生成・Argon2id)や persist_lock の待ちを伴うコマンドは async 指定で
// メインスレッド外で実行する(同期コマンドはメインスレッドで動き、その間ウィンドウが
// 固まる)。Vault の書き出し・削除・読み込みと状態の確定は persist_lock の内側で行う。
// create_account / restore_account / get_status の存在確認はロック外の早期判定に
// すぎず、上書き防止の正本は install_new_account 内(ロック下)の再確認である。

#[tauri::command(async)]
fn create_account(state: tauri::State<AppState>) -> Result<Zeroizing<String>, String> {
    ensure_single_instance(&state)?;
    // 複数アカウント対応: 既存 Vault があっても作成できる(別ファイルに書く)。
    // 二重に作成途中にならないよう pending の確認から格納まで同じロックで直列化する。
    let mut pending = state.pending.lock().map_err(|_| "lock poisoned")?;
    if pending.is_some() {
        return Err("creation in progress".into());
    }
    let new = Account::create(now()).map_err(|_| "account creation failed")?;
    // 表示用に UI へ渡す 1 回限りのコピー。直列化の後に破棄されるときゼロ化される。
    // ホスト側の正本は NewAccount 内でゼロ化つつ保持される。IPC の直列化バッファと
    // WebView 側の文字列はゼロ化できない(表示のために避けられない露出として受容)。
    let phrase = Zeroizing::new(new.recovery_phrase.as_str().to_owned());
    *pending = Some(new);
    Ok(phrase)
}


/// パスワード入力を検証する。自動アンロックで `password` を保持していない場合は、
/// 入力されたパスワードから導出した `VaultKey` と保持中の鍵を比較する。
fn verify_password_locked(state: &AppState, password: &[u8]) -> Result<(), String> {
    let stored_pw = state.password.lock().map_err(|_| "lock poisoned")?;
    if let Some(stored) = stored_pw.as_ref() {
        let (a, b) = (stored.as_bytes(), password);
        let mut diff = (a.len() != b.len()) as u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        return if diff == 0 {
            Ok(())
        } else {
            Err("wrong password".into())
        };
    }
    drop(stored_pw);
    let current_key = state
        .vault_key
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone()
        .ok_or("locked")?;
    if current_key
        .verify_password(password)
        .map_err(|_| "wrong password")?
    {
        Ok(())
    } else {
        Err("wrong password".into())
    }
}

/// パスワードを確かめてから、ロック解除中のアカウントのリカバリーフレーズを作り直す。
/// フレーズは Vault に保管したエントロピー(フレーズと等価)から再構成する。
fn phrase_with_password(state: &AppState, password: &str) -> Result<RecoveryPhrase, String> {
    // switch_account / persist_vault と直列化し、ロック順序も persist_vault_locked
    // (entropy -> password) と一致させて AB-BA デッドロックとクロスアカウント TOCTOU を防ぐ。
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let entropy = state.entropy.lock().map_err(|_| "lock poisoned")?;
    let entropy = entropy.as_ref().ok_or("locked")?;
    verify_password_locked(state, password.as_bytes())?;
    Ok(RecoveryPhrase::from_entropy(entropy))
}

/// リカバリーフレーズを再表示する(パスワードの再入力が必要)。
#[tauri::command(async)]
fn reveal_recovery_phrase(password: String, state: tauri::State<AppState>) -> Result<Zeroizing<String>, String> {
    let password = Zeroizing::new(password);
    let phrase = phrase_with_password(&state, &password)?;
    Ok(Zeroizing::new(phrase.as_str().to_owned()))
}

/// リカバリーフレーズをテキストファイルに書き出す。
///
/// アカウント作成中(pending がある)はそのフレーズを、それ以外はロック解除中の
/// アカウントのフレーズを書き出す(後者はパスワードの再入力が必要)。
#[tauri::command(async)]
fn export_recovery_phrase(path: String, password: Option<String>, state: tauri::State<AppState>) -> Result<(), String> {
    ensure_single_instance(&state)?;
    let phrase_str: Zeroizing<String> = {
        let guard = state.pending.lock().map_err(|_| "lock poisoned")?;
        if let Some(p) = guard.as_ref() {
            Zeroizing::new(p.recovery_phrase.as_str().to_owned())
        } else {
            drop(guard);
            let pw = Zeroizing::new(password.ok_or("password required")?);
            let phrase = phrase_with_password(&state, &pw)?;
            Zeroizing::new(phrase.as_str().to_owned())
        }
    };
    if path.trim().is_empty() {
        return Err("保存先が選ばれていません".into());
    }
    // パストラバーサルの心配はない(利用者自身がダイアログで選んだ保存先)が、
    // 既存ファイルの silent な上書きは避ける(platform::write_user_file が拒否する)。
    let out = std::path::Path::new(path.trim());
    let body = Zeroizing::new(format!(
        "kamelio リカバリーフレーズ
         ========================
         
         このファイルはアカウントを復元する唯一の手段です。
         安全な場所に保管し、他人と共有しないでください。
         紙に書き写して保管することを推奨します。
         
         {}
",
        phrase_str.as_str()
    ));
    platform::write_user_file(out, body.as_bytes())
}

/// オンボーディングを中断したとき、作成途中のアカウント(ルート鍵・フレーズ)を破棄する。
#[tauri::command]
fn abandon_onboarding(state: tauri::State<AppState>) {
    if let Ok(mut p) = state.pending.lock() {
        *p = None;
    }
}

/// OS 起動時の自動スタート(最小化起動)が有効かどうか。
#[tauri::command]
fn get_autostart() -> bool {
    #[cfg(all(not(kamelio_web), not(any(target_os = "android", target_os = "ios"))))]
    {
        crate::desktop_os::get_autostart()
    }
    #[cfg(any(kamelio_web, target_os = "android", target_os = "ios"))]
    {
        false
    }
}

/// OS 起動時の自動スタート(最小化起動)を切り替える。
#[tauri::command]
fn set_autostart(enabled: bool) -> Result<bool, String> {
    #[cfg(all(not(kamelio_web), not(any(target_os = "android", target_os = "ios"))))]
    {
        crate::desktop_os::set_autostart(enabled)?;
        Ok(crate::desktop_os::get_autostart())
    }
    #[cfg(any(kamelio_web, target_os = "android", target_os = "ios"))]
    {
        let _ = enabled;
        Err("autostart not supported".into())
    }
}

/// 保留中の `kamelio://` ディープリンクを取り出す(1 回だけ返す)。
#[tauri::command]
fn take_pending_deep_link(state: tauri::State<AppState>) -> Option<String> {
    state
        .pending_deep_link
        .lock()
        .ok()
        .and_then(|mut slot| slot.take())
}

/// 自分のアカウント ID(16 進)。ロック中はエラー。
#[tauri::command(async)]
fn get_account_id(state: tauri::State<AppState>) -> Result<String, String> {
    let c = state.client.lock().map_err(|_| "lock poisoned")?;
    let client = c.as_ref().ok_or("locked")?;
    Ok(client
        .account()
        .account_id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// 新しいクライアント状態を先に Vault へ書き、成功したときだけメモリ上の状態として
/// 確定する。既存の Vault は上書きしない(ラチェット・プレキー状態の消失を防ぐ)。
fn install_new_account(
    state: &AppState,
    client: Client,
    entropy: Zeroizing<[u8; 32]>,
    password: Zeroizing<String>,
    app_data: engine::AppData,
) -> Result<(), String> {
    ensure_single_instance(state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    // Vault ファイル名はアカウント ID 由来。アカウントごとに一意なので
    // 既存 Vault の上書きは構造的に起こらない。
    let hex: String = client
        .account()
        .account_id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let file = format!("kamelio-vault-{}.bin", &hex[..16]);
    let path = state.vault_dir.join(&file);
    if platform::exists(&path) {
        return Err("account exists".into());
    }
    let vault_key = match seal_and_write(&client, &entropy, &password, &app_data, &path) {
        Ok(k) => Some(k),
        // 新しい Vault は既に置かれている。ここで失敗扱いにすると、ディスク上には
        // アカウントがあるのに画面は先へ進めず、再試行も "account exists" になる。
        // まだ何も送信していないので、耐久性の未確定で巻き戻りの危険は生じない。
        Err(e) if e == platform::DIR_SYNC_FAILED => None,
        Err(e) => return Err(e),
    };
    register_account(&state.vault_dir, &file, &hex, &app_data.profile_name);
    write_active_file(&state.vault_dir, &file);
    // 作成したアカウントがアクティブになる(サブアカウント追加は切り替えを兼ねる)。
    // それまでのアカウントの状態は永続化済みで、メモリ上の秘密は上書きでゼロ化される。
    bump_session(state);
    clear_session_caches(state);
    *state.app_data.lock().map_err(|_| "lock poisoned")? = app_data;
    *state.vault_path.lock().map_err(|_| "lock poisoned")? = path;
    *state.client.lock().map_err(|_| "lock poisoned")? = Some(client);
    *state.entropy.lock().map_err(|_| "lock poisoned")? = Some(entropy);
    *state.password.lock().map_err(|_| "lock poisoned")? = Some(password);
    *state.vault_key.lock().map_err(|_| "lock poisoned")? = vault_key;
    Ok(())
}

#[tauri::command(async)]
fn finalize_account(password: String, state: tauri::State<AppState>) -> Result<(), String> {
    let password = Zeroizing::new(password);
    if password.len() < 8 {
        return Err("password too short".into());
    }
    let pending = state
        .pending
        .lock()
        .map_err(|_| "lock poisoned")?
        .take()
        .ok_or("no pending account")?;
    let NewAccount {
        account,
        recovery_phrase,
        ..
    } = pending;
    let entropy = recovery_phrase.to_entropy().map_err(|_| "bad phrase")?;
    let client = Client::new(account, engine::PREKEY_STOCK, engine::PREKEY_STOCK);
    if let Err(e) = install_new_account(&state, client, entropy, password, engine::AppData::new()) {
        // 再試行できるよう、作成途中のアカウントをフレーズから戻す
        // (まだ何も公開していないので同じ鍵で作り直して安全)。
        if let Ok(again) = Account::restore(&recovery_phrase, now()) {
            if let Ok(mut p) = state.pending.lock() {
                *p = Some(again);
            }
        }
        return Err(e);
    }
    Ok(())
}

#[tauri::command(async)]
fn restore_account(
    phrase: String,
    password: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    // フレーズはルート鍵と等価な秘密。受け取った直後からゼロ化対象にする。
    let phrase = Zeroizing::new(phrase);
    let password = Zeroizing::new(password);
    if password.len() < 8 {
        return Err("password too short".into());
    }
    let parsed = RecoveryPhrase::parse(&phrase);
    let entropy = parsed.to_entropy().map_err(|_| "invalid recovery phrase")?;
    let new = Account::restore(&parsed, now()).map_err(|_| "restore failed")?;
    // 同じアカウントの二重追加は拒否する(状態の分裂を防ぐ)。
    let hex: String = new
        .account
        .account_id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if read_registry(&state.vault_dir)
        .iter()
        .any(|e| e.account == hex)
    {
        return Err("このアカウントは既に追加されています".into());
    }
    let client = Client::new(new.account, engine::PREKEY_STOCK, engine::PREKEY_STOCK);
    install_new_account(&state, client, entropy, password, engine::AppData::new())
}

/// 端末リンクで受け取ったアカウントを、この端末のアカウントとして導入する。
fn install_linked_account(
    state: &AppState,
    client: Client,
    entropy: Zeroizing<[u8; 32]>,
    password: Zeroizing<String>,
    app_data: engine::AppData,
) -> Result<(), String> {
    let hex: String = client
        .account()
        .account_id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    // 同じアカウントの二重追加は拒否する(状態の分裂を防ぐ)。
    if read_registry(&state.vault_dir).iter().any(|e| e.account == hex) {
        return Err("このアカウントは既にこの端末に追加されています".into());
    }
    install_new_account(state, client, entropy, password, app_data)
}

/// 検証済みの Vault 内容をメモリ上の状態へ反映する。呼び出し側は `persist_lock` を保持していること。
#[allow(clippy::too_many_arguments)]
fn install_unlocked_locked(
    state: &AppState,
    path: &std::path::Path,
    file: Option<&str>,
    password: Option<Zeroizing<String>>,
    app_data: engine::AppData,
    client: Client,
    entropy: Zeroizing<[u8; 32]>,
    vault_key: VaultKey,
    update_active: bool,
) -> Result<(), String> {
    let hex: String = client
        .account()
        .account_id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let file_name = file.or_else(|| path.file_name().and_then(|f| f.to_str()));
    if let Some(f) = file_name {
        register_account(&state.vault_dir, f, &hex, &app_data.profile_name);
        if update_active {
            write_active_file(&state.vault_dir, f);
        }
    }
    if update_active {
        *state.vault_path.lock().map_err(|_| "lock poisoned")? = path.to_path_buf();
    }
    bump_session(state);
    clear_session_caches(state);
    *state.client.lock().map_err(|_| "lock poisoned")? = Some(client);
    *state.entropy.lock().map_err(|_| "lock poisoned")? = Some(entropy);
    *state.password.lock().map_err(|_| "lock poisoned")? = password;
    *state.vault_key.lock().map_err(|_| "lock poisoned")? = Some(vault_key);
    // アンロック時点で既に Vault に保存されている通知は OS 通知済みとしてマークし、
    // 起動直後の追いつき同期で OS 通知が滝のように連発するのを防ぐ。
    let initial_seen: Vec<(String, u64, String)> = app_data
        .notifications
        .iter()
        .skip(app_data.notifications.len().saturating_sub(512))
        .map(|n| (n.id.clone(), n.at, n.text.clone()))
        .collect();
    *state.app_data.lock().map_err(|_| "lock poisoned")? = app_data;
    if let Ok(mut q) = state.os_notifs.lock() {
        q.clear();
    }
    if let Ok(mut seen) = state.os_notif_seen.lock() {
        *seen = initial_seen;
    }
    state
        .unlocked_at
        .store(now(), std::sync::atomic::Ordering::Relaxed);
    // このアカウントで Tor 接続が有効なら、アンロック直後からバックグラウンドで
    // 準備を始める(通信そのものは各操作が Tor の準備完了を待つ)。Tor オフなら何もしない。
    // persist_lock 保持中に Starting だけ確定する(実際の初期化は別スレッド)ので、
    // 直後のアカウント切り替え・ロックと競合しても古い設定で起動しない。
    let tor_enabled = state.app_data.lock().map(|d| d.tor_enabled).unwrap_or(false);
    if crate::platform::TOR_SUPPORTED && tor_enabled {
        crate::platform::tor_warmup(&state.vault_dir);
    }
    Ok(())
}

/// Vault を開いて検証し、メモリ上の状態へ反映する。呼び出し側は `persist_lock` を保持していること。
fn open_and_install_locked(
    state: &AppState,
    path: &std::path::Path,
    file: Option<&str>,
    password: Zeroizing<String>,
    update_active: bool,
) -> Result<(), String> {
    let data = platform::read(path).map_err(|_| "vault not found")?;
    let (payload, vault_key) =
        Vault::open_with_key(password.as_bytes(), &data).map_err(|_| "wrong password")?;
    install_decrypted_locked(
        state,
        path,
        file,
        Some(password),
        vault_key,
        payload,
        update_active,
    )
}

/// 復号済みペイロードからメモリ上の状態へ反映する(パスワード経路と鍵マテリアル経路で共有)。
#[allow(clippy::too_many_arguments)]
fn install_decrypted_locked(
    state: &AppState,
    path: &std::path::Path,
    file: Option<&str>,
    password: Option<Zeroizing<String>>,
    vault_key: VaultKey,
    payload: Zeroizing<Vec<u8>>,
    update_active: bool,
) -> Result<(), String> {
    let (snapshot, app_data) = engine::unwrap_envelope(&payload)?;
    let entropy = extract_entropy(&snapshot)?;
    let (client, _next_root) = Client::import_state(&snapshot).map_err(|_| "bad snapshot")?;
    install_unlocked_locked(
        state,
        path,
        file,
        password,
        app_data,
        client,
        entropy,
        vault_key,
        update_active,
    )
}

/// Vault バックアップのメタ情報(本体はブラウザ版では `kamelio_take_vault_backup` で取り出す)。
#[derive(serde::Serialize)]
pub struct VaultBackupInfo {
    name: String,
    size: usize,
}

/// 現在のアカウントの Vault バックアップ(パスワードで暗号化済みのファイルそのもの)を用意する。
/// 最新の状態を Vault に書き出してから読み出す。本体は `vault_backup_cache` に入る。
#[cfg_attr(not(kamelio_web), allow(dead_code))]
pub(crate) fn prepare_vault_backup_core(state: &AppState) -> Result<VaultBackupInfo, String> {
    ensure_single_instance(state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    persist_vault_locked(state)?;
    let path = active_vault_path(state);
    let bytes = platform::read(&path).map_err(|_| "vault not found".to_string())?;
    if bytes.len() < 12 || bytes.len() > 24 * 1024 * 1024 {
        return Err("bad vault backup".into());
    }
    let name = path
        .file_name()
        .and_then(|f| f.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .unwrap_or("kamelio-vault.bin")
        .to_string();
    let size = bytes.len();
    *state.vault_backup_cache.lock().map_err(|_| "lock poisoned")? = Some(bytes);
    Ok(VaultBackupInfo { name, size })
}

#[tauri::command(async)]
fn prepare_vault_backup(state: tauri::State<AppState>) -> Result<VaultBackupInfo, String> {
    #[cfg(not(kamelio_web))]
    {
        let _ = state;
        Err("vault backup download is only supported on web".into())
    }
    #[cfg(kamelio_web)]
    {
        prepare_vault_backup_core(&state)
    }
}

/// 用意した Vault バックアップの本体を取り出す(取り出したら消える)。
#[cfg_attr(not(kamelio_web), allow(dead_code))]
pub(crate) fn take_vault_backup_core(state: &AppState) -> Vec<u8> {
    state
        .vault_backup_cache
        .lock()
        .ok()
        .and_then(|mut c| c.take())
        .unwrap_or_default()
}

/// Vault バックアップを復元してアクティブなアカウントとして追加する。
/// ファイルは暗号化済みの Vault そのもの。パスワードで開けることを確かめてから保存する。
#[cfg_attr(not(kamelio_web), allow(dead_code))]
pub(crate) fn import_vault_backup_core(
    state: &AppState,
    bytes: &[u8],
    password: Zeroizing<String>,
) -> Result<String, String> {
    ensure_single_instance(state)?;
    if bytes.len() < 12 || bytes.len() > 24 * 1024 * 1024 {
        return Err("bad vault backup".into());
    }
    let (payload, vault_key) =
        Vault::open_with_key(password.as_bytes(), bytes).map_err(|_| "wrong password")?;
    let (snapshot, app_data) = engine::unwrap_envelope(&payload)?;
    let entropy = extract_entropy(&snapshot)?;
    let (client, _next_root) = Client::import_state(&snapshot).map_err(|_| "bad snapshot")?;
    let hex: String = client
        .account()
        .account_id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let file = format!("kamelio-vault-{}.bin", &hex[..16]);
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if read_registry(&state.vault_dir)
        .iter()
        .any(|e| e.account == hex || e.file == file)
    {
        return Err("account exists".into());
    }
    let path = state.vault_dir.join(&file);
    if platform::exists(&path) {
        return Err("account exists".into());
    }
    if let Err(e) = platform::write_durable(&path, bytes) {
        let _ = platform::remove(&path);
        return Err(e);
    }
    if let Err(e) = install_unlocked_locked(
        state,
        &path,
        Some(&file),
        Some(password),
        app_data,
        client,
        entropy,
        vault_key,
        true,
    ) {
        let _ = platform::remove(&path);
        return Err(e);
    }
    Ok(hex)
}

#[tauri::command(async)]
fn unlock(password: String, state: tauri::State<AppState>) -> Result<bool, String> {
    let password = Zeroizing::new(password);
    ensure_single_instance(&state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let path = active_vault_path(&state);
    open_and_install_locked(&state, &path, None, password, false)?;
    Ok(true)
}

/// ブラウザ版の自動解除用に、現在の Vault マスターキーマテリアルとアクティブなファイル名を返す。
/// 呼び出し側は必ず端末側の非抽出鍵等でラップしてから保存し、平文を残さないこと。
#[cfg_attr(not(kamelio_web), allow(dead_code))]
pub(crate) fn export_unlock_wrap_material_core(
    state: &AppState,
) -> Result<(String, Zeroizing<Vec<u8>>), String> {
    ensure_single_instance(state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if state.client.lock().map_err(|_| "lock poisoned")?.is_none() {
        return Err("locked".into());
    }
    let key = {
        let cached = state
            .vault_key
            .lock()
            .map_err(|_| "lock poisoned")?
            .clone();
        match cached {
            Some(k) => k,
            None => {
                // `DIR_SYNC_FAILED` 後にまだ再シールしていない場合は、まず Vault を
                // 書き直してディスク上のヘッダ(salt/params)と鍵を一致させる。
                persist_vault_locked(state)?;
                state
                    .vault_key
                    .lock()
                    .map_err(|_| "lock poisoned")?
                    .clone()
                    .ok_or("locked")?
            }
        }
    };
    let file = active_vault_path(state)
        .file_name()
        .and_then(|f| f.to_str())
        .ok_or("vault not found")?
        .to_string();
    Ok((file, key.export_material()))
}

/// アクティブな Vault のファイル名を返す。
/// `require_unlocked` が true のときはアンロック中のみ返し、ロック中なら空文字を返す。
/// false のときはロック中でもレジストリに登録済みのアクティブ Vault ファイル名を返す。
#[cfg_attr(not(kamelio_web), allow(dead_code))]
pub(crate) fn active_vault_file_core(
    state: &AppState,
    require_unlocked: bool,
) -> Result<String, String> {
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if require_unlocked && state.client.lock().map_err(|_| "lock poisoned")?.is_none() {
        return Ok(String::new());
    }
    let file = match active_vault_path(state).file_name().and_then(|f| f.to_str()) {
        Some(f) if !f.is_empty() => f.to_string(),
        _ => return Ok(String::new()),
    };
    if !require_unlocked
        && !read_registry(&state.vault_dir)
            .iter()
            .any(|e| e.file == file)
    {
        return Ok(String::new());
    }
    Ok(file)
}

/// ラップを開いたマスターキーマテリアルで指定 Vault をアンロックする(パスワードは保持しない)。
#[cfg_attr(not(kamelio_web), allow(dead_code))]
pub(crate) fn unlock_with_vault_key_material_core(
    state: &AppState,
    vault_file: &str,
    material: &[u8],
    closed_at_ms: u64,
) -> Result<bool, String> {
    let material = Zeroizing::new(material.to_vec());
    let key = VaultKey::from_material(&material).map_err(|_| "unlock failed")?;
    ensure_single_instance(state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let entries = read_registry(&state.vault_dir);
    if !entries.iter().any(|e| e.file == vault_file) {
        return Err("unknown account".into());
    }
    let path = state.vault_dir.join(vault_file);
    let data = platform::read(&path).map_err(|_| "vault not found")?;
    let payload = Vault::open_with_vault_key(&key, &data).map_err(|_| "unlock failed")?;
    let (_, unlocked_app_data) = engine::unwrap_envelope(&payload)?;
    let now_ms = now().saturating_mul(1000);
    if !crate::auto_unlock_within_window(now_ms, closed_at_ms, unlocked_app_data.lock_mins) {
        return Err("auto unlock expired".into());
    }
    install_decrypted_locked(
        state,
        &path,
        Some(vault_file),
        None,
        key,
        payload,
        true,
    )?;
    Ok(true)
}

/// タブを閉じてから `lock_mins` 分以内か(lock_mins == 0 なら無制限)。
/// 欠損した閉鎖時刻(0)や大きな未来時刻(NTP 調整を超えた逆行・改ざん)は期限切れ扱いとする。
#[cfg_attr(not(kamelio_web), allow(dead_code))]
pub(crate) fn auto_unlock_within_window(now_ms: u64, closed_at_ms: u64, lock_mins: u64) -> bool {
    const MAX_BACKWARD_SKEW_MS: u64 = 60_000;
    if lock_mins == 0 {
        return true;
    }
    if closed_at_ms == 0 {
        return false;
    }
    if closed_at_ms > now_ms {
        return closed_at_ms - now_ms <= MAX_BACKWARD_SKEW_MS;
    }
    now_ms - closed_at_ms <= lock_mins.saturating_mul(60_000)
}


/// アカウント一覧(レジストリ由来)。ロック中でも参照できる。
/// active は現在アクティブな Vault のファイル名。
#[derive(serde::Serialize)]
pub struct AccountInfo {
    file: String,
    account: String,
    /// 表示名(Vault を開けたときに記録される。未設定・未確認なら空)。
    name: String,
    active: bool,
}

#[tauri::command]
fn list_accounts(state: tauri::State<AppState>) -> Vec<AccountInfo> {
    let active_file = active_vault_path(&state)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or("")
        .to_string();
    read_registry(&state.vault_dir)
        .into_iter()
        .map(|e| AccountInfo {
            active: e.file == active_file,
            file: e.file,
            account: e.account,
            name: e.name,
        })
        .collect()
}

/// アカウントの切り替え。対象 Vault をパスワードで開けることを確認してから
/// 現在の状態を手放す(パスワードが違えば現在のセッションはそのまま)。
/// 切り替え後は対象アカウントがアクティブになる。
#[tauri::command(async)]
fn switch_account(file: String, password: String, state: tauri::State<AppState>) -> Result<(), String> {
    let password = Zeroizing::new(password);
    ensure_single_instance(&state)?;
    // レジストリ検査・Vault 読み込み・切り替え全体を persist_lock で直列化する
    // (同時 switch_account によるラチェット巻き戻り、reset_device との競合を防ぐ)。
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    // 指定されたファイルはレジストリに登録済みのものだけ(パストラバーサル防止)。
    let entries = read_registry(&state.vault_dir);
    if !entries.iter().any(|e| e.file == file) {
        return Err("unknown account".into());
    }
    let path = state.vault_dir.join(&file);
    let current = active_vault_path(&state);
    if path == current && state.client.lock().map_err(|_| "lock poisoned")?.is_some() {
        return Ok(());
    }
    open_and_install_locked(&state, &path, Some(&file), password, path != current)
}

/// パスワードを忘れたときのやり直し: ロック中に限り、この端末の Vault を削除する。
/// 削除後はリカバリーフレーズからの復元(または新規作成)に進む。端末にしか無い
/// 会話の状態は失われるため、UI 側で明示的な確認を取ってから呼ぶこと。
#[tauri::command(async)]
fn reset_device(vault_file: Option<String>, state: tauri::State<AppState>) -> Result<(), String> {
    ensure_single_instance(&state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if state.client.lock().map_err(|_| "lock poisoned")?.is_some() {
        return Err("unlocked".into());
    }
    let entries = read_registry(&state.vault_dir);
    let path = match vault_file.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(f) => {
            if !entries.iter().any(|e| e.file == f) {
                return Err("unknown account".into());
            }
            state.vault_dir.join(f)
        }
        None => active_vault_path(&state),
    };
    match platform::remove(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("reset failed".into()),
    }
    // レジストリからも除去し、削除対象がアクティブだった場合は次のアカウントへ切り替える。
    if let Some(file) = path.file_name().and_then(|f| f.to_str()) {
        let remaining: Vec<AccountEntry> = entries
            .into_iter()
            .filter(|e| e.file != file)
            .collect();
        write_registry(&state.vault_dir, &remaining);
        let next_file = remaining
            .first()
            .map(|e| e.file.clone())
            .unwrap_or_else(|| "kamelio-vault.bin".to_string());
        if active_vault_path(&state) == path {
            if remaining.is_empty() {
                let _ = platform::remove(&state.vault_dir.join("active-account"));
            } else {
                write_active_file(&state.vault_dir, &next_file);
            }
            if let Ok(mut vp) = state.vault_path.lock() {
                *vp = state.vault_dir.join(next_file);
            }
        }
    }
    platform::remove_stale_temp_files(&state.vault_dir, std::time::Duration::ZERO);
    if let Ok(mut p) = state.pending.lock() {
        *p = None;
    }
    Ok(())
}

/// ロック。実行中の unlock・アカウント確定(persist_lock を保持して状態を書く)の
/// 完了を待ってから消すので、消した後に鍵・パスワードが書き戻されることはない。
/// 待つ可能性があるため、メインスレッド外で実行する。
#[tauri::command(async)]
fn lock_app(state: tauri::State<AppState>) {
    lock_app_core(&state);
}

/// 音声スペースの参加状態をネイティブ側へ伝える(トレイに隠れている間の自動ロックを抑止する)。
/// ブラウザ版・モックでは何もしない。
#[tauri::command]
fn set_space_active(active: bool, state: tauri::State<AppState>) {
    state
        .space_active
        .store(active, std::sync::atomic::Ordering::SeqCst);
}

/// ロックの本体(自動ロックのタイマからも呼ぶ)。
pub(crate) fn lock_app_core(state: &AppState) {
    let _guard = state.persist_lock.lock();
    clear_unlocked_state_locked(state);
}

fn clear_unlocked_state_locked(state: &AppState) {
    bump_session(state);
    clear_session_caches(state);
    if let Ok(mut c) = state.client.lock() {
        *c = None;
    }
    if let Ok(mut e) = state.entropy.lock() {
        *e = None;
    }
    if let Ok(mut p) = state.password.lock() {
        *p = None;
    }
    if let Ok(mut k) = state.vault_key.lock() {
        *k = None;
    }
    if let Ok(mut p) = state.pending.lock() {
        *p = None;
    }
    if let Ok(mut d) = state.app_data.lock() {
        *d = engine::AppData::new();
    }
}

/// ログアウト: パスワードを確かめたうえで、現在アクティブなアカウントの Vault を
/// この端末から削除し、メモリ上の秘密もすべて破棄する。
/// 戻り値は「この端末に他のアカウントが残っているか」(true ならロック画面、false なら初期画面へ)。
#[tauri::command(async)]
fn logout_account(password: String, state: tauri::State<AppState>) -> Result<bool, String> {
    logout_account_core(&state, password)
}

pub(crate) fn logout_account_core(state: &AppState, password: String) -> Result<bool, String> {
    let password = Zeroizing::new(password);
    ensure_single_instance(state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    verify_password_locked(state, password.as_bytes())?;
    let path = active_vault_path(state);
    match platform::remove(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("reset failed".into()),
    }
    clear_unlocked_state_locked(state);
    let entries = read_registry(&state.vault_dir);
    let remaining: Vec<AccountEntry> = if let Some(file) = path.file_name().and_then(|f| f.to_str()) {
        entries.into_iter().filter(|e| e.file != file).collect()
    } else {
        entries
    };
    write_registry(&state.vault_dir, &remaining);
    let next_file = remaining
        .first()
        .map(|e| e.file.clone())
        .unwrap_or_else(|| "kamelio-vault.bin".to_string());
    if remaining.is_empty() {
        let _ = platform::remove(&state.vault_dir.join("active-account"));
    } else {
        write_active_file(&state.vault_dir, &next_file);
    }
    if let Ok(mut vp) = state.vault_path.lock() {
        *vp = state.vault_dir.join(next_file);
    }
    platform::remove_stale_temp_files(&state.vault_dir, std::time::Duration::ZERO);
    Ok(!remaining.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_session_caches_empties_operator_cache() {
        let dir = std::env::temp_dir().join(format!(
            "kamelio-app-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = AppState::new(dir.clone(), dir.join("vault.bin"), None);
        {
            let mut cache = state.operator_cache.lock().unwrap();
            cache.insert(
                "a".repeat(64),
                engine::OperatorAccountStatus {
                    account: "a".repeat(64),
                    verified: true,
                    nodes: Vec::new(),
                    checked_at: 123,
                },
            );
        }
        assert!(!state.operator_cache.lock().unwrap().is_empty());
        clear_session_caches(&state);
        assert!(state.operator_cache.lock().unwrap().is_empty());
    }

    #[test]
    fn auto_unlock_window_rules() {
        assert!(auto_unlock_within_window(20 * 60_000, 10 * 60_000, 15));
        assert!(auto_unlock_within_window(25 * 60_000, 10 * 60_000, 15));
        assert!(!auto_unlock_within_window(25 * 60_000 + 1, 10 * 60_000, 15));
        assert!(!auto_unlock_within_window(26 * 60_000, 10 * 60_000, 15));
        // lock_mins == 0 は無制限。
        assert!(auto_unlock_within_window(999_999_999, 10 * 60_000, 0));
        assert!(auto_unlock_within_window(999_999_999, 0, 0));
        // 閉鎖時刻の欠損(0)は fail-closed。
        assert!(!auto_unlock_within_window(20 * 60_000, 0, 15));
        // 秒切り捨て・微小な NTP 逆行(<= 60秒)は許容し、大きな未来時刻は拒否する。
        assert!(auto_unlock_within_window(10 * 60_000, 10 * 60_000 + 999, 15));
        assert!(auto_unlock_within_window(10 * 60_000, 10 * 60_000 + 60_000, 15));
        assert!(!auto_unlock_within_window(10 * 60_000, 10 * 60_000 + 60_001, 15));
    }

    #[test]
    fn auto_unlock_roundtrip_expiry_verify_and_persist() {
        let dir = std::env::temp_dir().join(format!(
            "kamelio-autounlock-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = AppState::new(dir.clone(), dir.join("kamelio-vault.bin"), None);
        let new = Account::create(now()).unwrap();
        let expected_phrase = new.recovery_phrase.as_str().to_owned();
        let entropy = new.recovery_phrase.to_entropy().unwrap();
        let client = Client::new(new.account, engine::PREKEY_STOCK, engine::PREKEY_STOCK);
        let mut app_data = engine::AppData::new();
        app_data.lock_mins = 15;
        install_new_account(
            &state,
            client,
            entropy,
            Zeroizing::new("correct-password".to_string()),
            app_data,
        )
        .unwrap();

        let (file, material) = export_unlock_wrap_material_core(&state).unwrap();
        assert_eq!(active_vault_file_core(&state, true).unwrap(), file);
        assert_eq!(active_vault_file_core(&state, false).unwrap(), file);

        // DIR_SYNC_FAILED 後の回復経路(vault_key=None, password=Some)でも保存・エクスポート可能。
        *state.vault_key.lock().unwrap() = None;
        persist_vault(&state).unwrap();
        assert!(state.vault_key.lock().unwrap().is_some());
        let (file2, material2) = export_unlock_wrap_material_core(&state).unwrap();
        assert_eq!(file2, file);
        // 再シール後のマテリアルを使用する(salt が更新されているため)。
        drop(material);

        // ロック後は require_unlocked=true が空を返す。
        lock_app_core(&state);
        assert_eq!(active_vault_file_core(&state, true).unwrap(), "");
        assert_eq!(active_vault_file_core(&state, false).unwrap(), file);

        // 期限切れの closed_at_ms ではアンロックできない。
        let now_ms = now().saturating_mul(1000);
        let expired_ms = now_ms.saturating_sub(20 * 60_000);
        let err = unlock_with_vault_key_material_core(&state, &file, &material2, expired_ms)
            .unwrap_err();
        assert_eq!(err, "auto unlock expired");
        assert!(state.client.lock().unwrap().is_none());

        // 期限内ならアンロックでき、password は None のまま保存・パスワード照合が動く。
        assert!(
            unlock_with_vault_key_material_core(&state, &file, &material2, now_ms).unwrap()
        );
        assert!(state.password.lock().unwrap().is_none());
        assert!(state.vault_key.lock().unwrap().is_some());
        assert!(phrase_with_password(&state, "wrong-password").is_err());
        let revealed = phrase_with_password(&state, "correct-password").unwrap();
        assert_eq!(revealed.as_str(), expected_phrase);

        // パスワード非保持のまま再シールしても、その後パスワードで通常どおり開ける。
        persist_vault(&state).unwrap();
        lock_app_core(&state);
        {
            let _g = state.persist_lock.lock().unwrap();
            open_and_install_locked(
                &state,
                &dir.join(&file),
                Some(&file),
                Zeroizing::new("correct-password".to_string()),
                true,
            )
            .unwrap();
        }
        assert!(state.client.lock().unwrap().is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_vault_fails_on_poisoned_app_data_instead_of_writing_empty() {
        let dir = std::env::temp_dir().join(format!(
            "kamelio-poison-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = AppState::new(dir.clone(), dir.join("kamelio-vault.bin"), None);
        let new = Account::create(now()).unwrap();
        let entropy = new.recovery_phrase.to_entropy().unwrap();
        let client = Client::new(new.account, engine::PREKEY_STOCK, engine::PREKEY_STOCK);
        let mut app_data = engine::AppData::new();
        app_data.lock_mins = 15;
        install_new_account(
            &state,
            client,
            entropy,
            Zeroizing::new("correct-password".to_string()),
            app_data,
        )
        .unwrap();
        persist_vault(&state).unwrap();
        let vault_path = active_vault_path(&state);
        let before = std::fs::read(&vault_path).unwrap();

        // app_data の Mutex を poison する(保持したままパニック)。
        std::thread::scope(|s| {
            let handle = s.spawn(|| {
                let _guard = state.app_data.lock().unwrap();
                panic!("intentional poison for test");
            });
            // パニックは join で回収する(scope 抜けで伝播させない)。
            let _ = handle.join();
        });
        assert!(state.app_data.lock().is_err());

        // ポイズン後は空データの上書きではなくエラーになる。Vault は変わらない。
        let err = persist_vault(&state).unwrap_err();
        assert_eq!(err, "lock poisoned");
        let after = std::fs::read(&vault_path).unwrap();
        assert_eq!(before, after);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
