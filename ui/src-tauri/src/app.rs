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
use kamelio_core::vault::Vault;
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
    /// オンボーディング途中の新規アカウント(パスワード確定前)。
    pending: Mutex<Option<NewAccount>>,
    /// アプリデータ(ノード設定・連絡先・メッセージ履歴)。
    /// Vault 内にクライアント状態と一緒に暗号化して保存する。
    app_data: Mutex<engine::AppData>,
    /// Vault 書き出しの直列化。export から rename までを保持し、古いスナップショット
    /// が後から rename されて新しい状態を上書きする(ラチェット巻き戻し)のを防ぐ。
    persist_lock: Mutex<()>,
    /// 内蔵 Tor(arti)ランタイム。必要になってから遅延ブートストラップする。
    /// 接続はロックの外で行う(`engine::tor_runtime` で共有を得る)。
    tor: Mutex<Option<std::sync::Arc<platform::TorRuntime>>>,
    /// 単一インスタンスの保証。Vault と同じディレクトリのロックファイルに対する
    /// OS の排他ロック(プロセス終了で自動解放)。取れなかった(別インスタンスが
    /// 起動中)場合は None で、Vault に触れるコマンドはすべて拒否する。
    /// 2 つのプロセスが同じ Vault を読み書きすると、後から保存した側が他方の
    /// 新しいラチェット状態を上書きし、メッセージ鍵・ノンスが再利用される。
    instance_lock: Mutex<Option<platform::InstanceLock>>,
    /// ノードホスティング(オニオンサービス)のアドレス。起動済みなら Some。
    hosting_onion: Mutex<Option<String>>,
    /// ノードホスティングの起動状況(UI 表示用)。
    #[cfg_attr(kamelio_web, allow(dead_code))]
    hosting_status: Mutex<engine::HostingStatus>,
    /// アカウント状態(client / app_data)を差し替えるたびに増える世代番号。
    /// 差し替えは persist_lock の下で、client を書き換える前に増やす。長い処理
    /// (識別情報の公開など)は開始時の値と照合し、途中で別アカウントに
    /// 切り替わっていたら中断する(別アカウントの鍵で署名・保存しない)。
    session_gen: std::sync::atomic::AtomicU64,
    /// 識別情報の公開を直列化する(手動と自動再公開の競合で古い内容が勝たないように)。
    publish_lock: Mutex<()>,
    /// 起動中のオニオンサービス(停止用ハンドル)。
    #[cfg_attr(kamelio_web, allow(dead_code))]
    hosting_service: Mutex<Option<platform::OnionService>>,
    /// ホスティング用のノード本体。停止・再開をまたいで使い回す(同じジャーナルを
    /// 二重に開かないため。保管内容は Vault と同じディレクトリに永続化される)。
    #[cfg_attr(kamelio_web, allow(dead_code))]
    hosting_server: Mutex<Option<std::sync::Arc<kamelio_net::server::NodeServer>>>,
    /// アクティブなアカウントの Vault パス。切り替えで変わる。
    vault_path: Mutex<PathBuf>,
    /// Vault を置くディレクトリ(不変)。インスタンスロック・シード・
    /// アカウントレジストリはここを使う。
    vault_dir: PathBuf,
    /// 復号済み画像の一時キャッシュ(参照, データ URL)。ロック・切り替えで捨てる。
    media_cache: Mutex<std::collections::VecDeque<(String, String)>>,
    /// ネットワークから直接取った投稿(ユーザーページ・返信先など)の一時キャッシュ。
    foreign_posts: Mutex<std::collections::VecDeque<engine::CachedPost>>,
    /// 端末リンク(新しい端末の側)の進行中の状態。
    link_join: Mutex<Option<engine::devices::JoinState>>,
    /// 端末リンク(既存の端末の側)の進行中の状態。
    link_accept: Mutex<Option<engine::devices::AcceptState>>,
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
            pending: Mutex::new(None),
            persist_lock: Mutex::new(()),
            tor: Mutex::new(None),
            app_data: Mutex::new(engine::AppData::new()),
            instance_lock: Mutex::new(instance_lock),
            hosting_onion: Mutex::new(None),
            hosting_status: Mutex::new(engine::HostingStatus::default()),
            session_gen: std::sync::atomic::AtomicU64::new(0),
            publish_lock: Mutex::new(()),
            hosting_service: Mutex::new(None),
            hosting_server: Mutex::new(None),
            vault_path: Mutex::new(vault_path),
            vault_dir,
            media_cache: Mutex::new(std::collections::VecDeque::new()),
            foreign_posts: Mutex::new(std::collections::VecDeque::new()),
            link_join: Mutex::new(None),
            link_accept: Mutex::new(None),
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

/// アカウントの差し替え・ロックのときに、手元の一時データを捨てる。
fn clear_session_caches(state: &AppState) {
    if let Ok(mut c) = state.media_cache.lock() {
        c.clear();
    }
    if let Ok(mut f) = state.foreign_posts.lock() {
        f.clear();
    }
    if let Ok(mut a) = state.link_accept.lock() {
        *a = None;
    }
    engine::extras::forget_identities();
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
            });
        }
    }
    out.sort_by(|a, b| a.file.cmp(&b.file));
    out
}

fn write_registry(dir: &std::path::Path, entries: &[AccountEntry]) {
    let arr: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| serde_json::json!({"file": e.file, "account": e.account}))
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

/// レジストリに登録する(既存なら account を埋める)。
fn register_account(dir: &std::path::Path, file: &str, account: &str) {
    let mut entries = read_registry(dir);
    if let Some(e) = entries.iter_mut().find(|e| e.file == file) {
        if !account.is_empty() {
            e.account = account.to_string();
        }
    } else {
        entries.push(AccountEntry {
            file: file.to_string(),
            account: account.to_string(),
        });
    }
    write_registry(dir, &entries);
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

pub(crate) fn now() -> u64 {
    platform::now_secs()
}

/// Vault に封をする。テストでは Argon2id のメモリを小さくする(本番は既定のパラメータ)。
fn seal_vault(password: &[u8], payload: &[u8]) -> Result<Vec<u8>, String> {
    #[cfg(test)]
    let sealed = Vault::seal_with_params(
        password,
        payload,
        &kamelio_crypto::password::Argon2idParams { m_cost_kib: 1024, t_cost: 1, p_cost: 1 },
    );
    #[cfg(not(test))]
    let sealed = Vault::seal(password, payload);
    sealed.map_err(|_| "seal failed".to_string())
}

/// 現在のクライアント状態を Vault に書き出す(§24.4)。
/// 永続化規律: ネットワーク送信は必ずこの成功後に行うこと。
/// 書き出しは `persist_lock` で直列化され、後に export した状態が必ず後に書かれる。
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
    // スナップショットの取得だけを client ロック下で行い、重いシール(Argon2id)と
    // 書き出しの間は client ロックを手放す(他のコマンドを待たせない)。
    // 書き出し順は persist_lock が保証する。
    let (snapshot, password) = {
        let c = state.client.lock().map_err(|_| "lock poisoned")?;
        let e = state.entropy.lock().map_err(|_| "lock poisoned")?;
        let p = state.password.lock().map_err(|_| "lock poisoned")?;
        match (c.as_ref(), e.as_ref(), p.as_ref()) {
            (Some(client), Some(entropy), Some(password)) => (
                client.export_state(entropy).map_err(|_| "export failed")?,
                password.clone(),
            ),
            _ => return Err("locked".into()),
        }
    };
    let app_bytes = state
        .app_data
        .lock()
        .map(|mut d| {
            // 履歴が増えて Vault に収まらなくなる前に、古いものから間引く
            // (書けない・読めない Vault に陥らないように)。
            engine::enforce_cbor_budget(&mut d);
            engine::app_data_to_cbor(&d)
        })
        .unwrap_or_default();
    let envelope = engine::wrap_envelope(&snapshot, &app_bytes);
    let data = seal_vault(password.as_bytes(), &envelope)?;
    platform::write_durable(&active_vault_path(state), &data)
}

/// クライアント状態を export → シール → 原子的に書き出す。
/// 呼び出し側は `persist_lock` を保持していること。
fn seal_and_write(
    client: &Client,
    entropy: &[u8; 32],
    password: &str,
    app_data: &engine::AppData,
    path: &std::path::Path,
) -> Result<(), String> {
    let snapshot = client.export_state(entropy).map_err(|_| "export failed")?;
    let envelope = engine::wrap_envelope(&snapshot, &engine::app_data_to_cbor(app_data));
    let data = seal_vault(password.as_bytes(), &envelope)?;
    platform::write_durable(path, &data)
}

/// スナップショット内の entropy を取り出す(export に再利用)。
fn extract_entropy(snapshot: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    // スナップショットは Vault 上限(16 MiB)まで大きくなりうるので、CBOR の
    // 既定上限(4 MiB)ではなくスナップショット上限で読む。値ツリーはゼロ化する。
    let v = Zeroizing::new(
        kamelio_cbor::decode_with_limits(
            snapshot,
            kamelio_client::snapshot::MAX_SNAPSHOT_LEN,
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )
        .map_err(|_| "bad snapshot cbor")?,
    );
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
    // 二重に作成途中にならないよう pending だけは拒否する。
    if state
        .pending
        .lock()
        .map_err(|_| "lock poisoned")?
        .is_some()
    {
        return Err("creation in progress".into());
    }
    let new = Account::create(now()).map_err(|_| "account creation failed")?;
    // 表示用に UI へ渡す 1 回限りのコピー。直列化の後に破棄されるときゼロ化される。
    // ホスト側の正本は NewAccount 内でゼロ化つきで保持される。IPC の直列化バッファと
    // WebView 側の文字列はゼロ化できない(表示のために避けられない露出として受容)。
    let phrase = Zeroizing::new(new.recovery_phrase.as_str().to_owned());
    *state.pending.lock().map_err(|_| "lock poisoned")? = Some(new);
    Ok(phrase)
}


/// パスワードを確かめてから、ロック解除中のアカウントのリカバリーフレーズを作り直す。
/// フレーズは Vault に保管したエントロピー(フレーズと等価)から再構成する。
fn phrase_with_password(state: &AppState, password: &str) -> Result<RecoveryPhrase, String> {
    let stored = state.password.lock().map_err(|_| "lock poisoned")?;
    let stored = stored.as_ref().ok_or("locked")?;
    // 長さ以外は定数時間で比べる(画面の前の第三者による総当たりの手掛かりを減らす)。
    let (a, b) = (stored.as_bytes(), password.as_bytes());
    let mut diff = (a.len() != b.len()) as u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    if diff != 0 {
        return Err("wrong password".into());
    }
    let entropy = state.entropy.lock().map_err(|_| "lock poisoned")?;
    let entropy = entropy.as_ref().ok_or("locked")?;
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
    let guard = state.pending.lock().map_err(|_| "lock poisoned")?;
    let unlocked_phrase;
    let phrase: &RecoveryPhrase = match guard.as_ref() {
        Some(p) => &p.recovery_phrase,
        None => {
            let pw = Zeroizing::new(password.ok_or("password required")?);
            unlocked_phrase = phrase_with_password(&state, &pw)?;
            &unlocked_phrase
        }
    };
    if path.trim().is_empty() {
        return Err("保存先が選ばれていません".into());
    }
    // パストラバーサルの心配はない(利用者自身がダイアログで選んだ保存先)が、
    // 既存ファイルの silent な上書きは避ける(platform::write_user_file が拒否する)。
    let out = std::path::Path::new(path.trim());
    let body = format!(
        "kamelio リカバリーフレーズ
         ========================
         
         このファイルはアカウントを復元する唯一の手段です。
         安全な場所に保管し、他人と共有しないでください。
         紙に書き写して保管することを推奨します。
         
         {}
",
        phrase.as_str()
    );
    platform::write_user_file(out, body.as_bytes())
}

/// オンボーディングを中断したとき、作成途中のアカウント(ルート鍵・フレーズ)を破棄する。
#[tauri::command]
fn abandon_onboarding(state: tauri::State<AppState>) {
    if let Ok(mut p) = state.pending.lock() {
        *p = None;
    }
}

/// 自分のアカウント ID(16 進)。ロック中はエラー。
#[tauri::command]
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
    match seal_and_write(&client, &entropy, &password, &app_data, &path) {
        Ok(()) => {}
        // 新しい Vault は既に置かれている。ここで失敗扱いにすると、ディスク上には
        // アカウントがあるのに画面は先へ進めず、再試行も "account exists" になる。
        // まだ何も送信していないので、耐久性の未確定で巻き戻りの危険は生じない。
        Err(e) if e == platform::DIR_SYNC_FAILED => {}
        Err(e) => return Err(e),
    }
    register_account(&state.vault_dir, &file, &hex);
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

#[tauri::command(async)]
fn unlock(password: String, state: tauri::State<AppState>) -> Result<bool, String> {
    let password = Zeroizing::new(password);
    ensure_single_instance(&state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let path = active_vault_path(&state);
    let data = platform::read(&path).map_err(|_| "vault not found")?;
    let payload = Vault::open(password.as_bytes(), &data).map_err(|_| "wrong password")?;
    let (snapshot, app_data) = engine::unwrap_envelope(&payload)?;
    let entropy = extract_entropy(&snapshot)?;
    let (client, _next_root) = Client::import_state(&snapshot).map_err(|_| "bad snapshot")?;
    // レジストリに account ID を登録(走査フォールバックで空になっている場合に埋まる)。
    let hex: String = client
        .account()
        .account_id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if let Some(file) = path.file_name().and_then(|f| f.to_str()) {
        register_account(&state.vault_dir, file, &hex);
    }
    bump_session(&state);
    clear_session_caches(&state);
    *state.client.lock().map_err(|_| "lock poisoned")? = Some(client);
    *state.entropy.lock().map_err(|_| "lock poisoned")? = Some(entropy);
    *state.password.lock().map_err(|_| "lock poisoned")? = Some(password);
    *state.app_data.lock().map_err(|_| "lock poisoned")? = app_data;
    Ok(true)
}


/// アカウント一覧(レジストリ由来)。ロック中でも参照できる。
/// active は現在アクティブな Vault のファイル名。
#[derive(serde::Serialize)]
pub struct AccountInfo {
    file: String,
    account: String,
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
    // 指定されたファイルはレジストリに登録済みのものだけ(パストラバーサル防止)。
    let entries = read_registry(&state.vault_dir);
    if !entries.iter().any(|e| e.file == file) {
        return Err("unknown account".into());
    }
    let path = state.vault_dir.join(&file);
    let current = active_vault_path(&state);
    if path == current {
        // 同じアカウント: ロック中なら普通にアンロック、開いていれば何もしない。
        if state.client.lock().map_err(|_| "lock poisoned")?.is_some() {
            return Ok(());
        }
        return unlock(password.to_string(), state).map(|_| ());
    }

    // 1. 先に対象を開いて検証する(ここで失敗する限り現状は変わらない)。
    let data = platform::read(&path).map_err(|_| "vault not found")?;
    let payload = Vault::open(password.as_bytes(), &data).map_err(|_| "wrong password")?;
    let (snapshot, app_data) = engine::unwrap_envelope(&payload)?;
    let entropy = extract_entropy(&snapshot)?;
    let (client, _next_root) = Client::import_state(&snapshot).map_err(|_| "bad snapshot")?;

    // 2. 状態を入れ替える。現在のアカウントは永続化済み(規律上つねに
    //    最新が書かれている)なので、そのまま手放せる。
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let hex: String = client
        .account()
        .account_id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    register_account(&state.vault_dir, &file, &hex);
    write_active_file(&state.vault_dir, &file);
    *state.vault_path.lock().map_err(|_| "lock poisoned")? = path;
    bump_session(&state);
    clear_session_caches(&state);
    *state.client.lock().map_err(|_| "lock poisoned")? = Some(client);
    *state.entropy.lock().map_err(|_| "lock poisoned")? = Some(entropy);
    *state.password.lock().map_err(|_| "lock poisoned")? = Some(password);
    *state.app_data.lock().map_err(|_| "lock poisoned")? = app_data;
    Ok(())
}

/// パスワードを忘れたときのやり直し: ロック中に限り、この端末の Vault を削除する。
/// 削除後はリカバリーフレーズからの復元(または新規作成)に進む。端末にしか無い
/// 会話の状態は失われるため、UI 側で明示的な確認を取ってから呼ぶこと。
#[tauri::command(async)]
fn reset_device(state: tauri::State<AppState>) -> Result<(), String> {
    ensure_single_instance(&state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if state.client.lock().map_err(|_| "lock poisoned")?.is_some() {
        return Err("unlocked".into());
    }
    let path = active_vault_path(&state);
    match platform::remove(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("reset failed".into()),
    }
    // レジストリからも除去する。
    if let Some(file) = path.file_name().and_then(|f| f.to_str()) {
        let entries: Vec<AccountEntry> = read_registry(&state.vault_dir)
            .into_iter()
            .filter(|e| e.file != file)
            .collect();
        write_registry(&state.vault_dir, &entries);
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
    let _guard = state.persist_lock.lock();
    bump_session(&state);
    clear_session_caches(&state);
    if let Ok(mut c) = state.client.lock() {
        *c = None;
    }
    if let Ok(mut e) = state.entropy.lock() {
        *e = None;
    }
    if let Ok(mut p) = state.password.lock() {
        *p = None;
    }
    if let Ok(mut p) = state.pending.lock() {
        *p = None;
    }
    if let Ok(mut d) = state.app_data.lock() {
        *d = engine::AppData::new();
    }
}
