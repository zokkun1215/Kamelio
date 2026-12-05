// kamelio Tauri ホスト。
//
// 永続化規律(§15.7)をここに内包する: 状態を変更する操作は
// 「暗号化 → export_state → Vault 永続化 → ネットワーク送信」の順序を守る。
// UI 側にこの規律を守らせないことが設計の要点。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;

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
    /// アプリデータ(ノード設定・連絡先・メッセージ履歴)。
    /// Vault 内にクライアント状態と一緒に暗号化して保存する。
    app_data: Mutex<engine::AppData>,
    /// Vault 書き出しの直列化。export から rename までを保持し、古いスナップショット
    /// が後から rename されて新しい状態を上書きする(ラチェット巻き戻し)のを防ぐ。
    persist_lock: Mutex<()>,
    /// 内蔵 Tor(arti)ランタイム。必要になってから遅延ブートストラップする。
    tor: Mutex<Option<kamelio_tor::tor::TorRuntime>>,
    /// 単一インスタンスの保証。Vault と同じディレクトリのロックファイルに対する
    /// OS の排他ロック(プロセス終了で自動解放)。取れなかった(別インスタンスが
    /// 起動中)場合は None で、Vault に触れるコマンドはすべて拒否する。
    /// 2 つのプロセスが同じ Vault を読み書きすると、後から保存した側が他方の
    /// 新しいラチェット状態を上書きし、メッセージ鍵・ノンスが再利用される。
    instance_lock: Mutex<Option<std::fs::File>>,
    /// ノードホスティング(オニオンサービス)のアドレス。起動済みなら Some。
    hosting_onion: Mutex<Option<String>>,
    /// ノードホスティングの起動状況(UI 表示用)。
    hosting_status: Mutex<engine::HostingStatus>,
    /// アカウント状態(client / app_data)を差し替えるたびに増える世代番号。
    /// 差し替えは persist_lock の下で、client を書き換える前に増やす。長い処理
    /// (識別情報の公開など)は開始時の値と照合し、途中で別アカウントに
    /// 切り替わっていたら中断する(別アカウントの鍵で署名・保存しない)。
    session_gen: std::sync::atomic::AtomicU64,
    /// 識別情報の公開を直列化する(手動と自動再公開の競合で古い内容が勝たないように)。
    publish_lock: Mutex<()>,
    /// 起動中のオニオンサービス(停止用ハンドル)。
    hosting_service: Mutex<Option<kamelio_tor::tor::OnionService>>,
    /// ホスティング用のノード本体。停止・再開をまたいで使い回す(同じジャーナルを
    /// 二重に開かないため。保管内容は Vault と同じディレクトリに永続化される)。
    hosting_server: Mutex<Option<std::sync::Arc<kamelio_net::server::NodeServer>>>,
    /// アクティブなアカウントの Vault パス。切り替えで変わる。
    vault_path: Mutex<PathBuf>,
    /// Vault を置くディレクトリ(不変)。インスタンスロック・シード・
    /// アカウントレジストリはここを使う。
    vault_dir: PathBuf,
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
    if let Ok(body) = std::fs::read_to_string(registry_path(dir)) {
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
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("kamelio-vault") && name.ends_with(".bin") {
                out.push(AccountEntry {
                    file: name,
                    account: String::new(),
                });
            }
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
    let _ = std::fs::write(registry_path(dir), body);
}

/// 最後にアクティブだった Vault のファイル名を記憶する。
fn write_active_file(dir: &std::path::Path, file: &str) {
    let _ = std::fs::write(dir.join("active-account"), file);
}

fn read_active_file(dir: &std::path::Path) -> Option<String> {
    let f = std::fs::read_to_string(dir.join("active-account")).ok()?;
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
    let f = acquire_instance_lock(&dir)?;
    // 専有できたときだけ、前回の書き込み途中の一時ファイルを掃除する。
    remove_stale_temp_files(&dir, std::time::Duration::from_secs(600));
    *held = Some(f);
    Ok(())
}

/// データディレクトリのロックファイルを排他ロックする。
fn acquire_instance_lock(dir: &std::path::Path) -> Result<std::fs::File, String> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("kamelio.lock"))
        .map_err(|_| "lock unavailable")?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err("already running".into()),
        Err(std::fs::TryLockError::Error(_)) => Err("lock unavailable".into()),
    }
}

#[derive(Serialize)]
struct Status {
    onboarded: bool,
    unlocked: bool,
}

pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
    let data = Vault::seal(password.as_bytes(), &envelope).map_err(|_| "seal failed")?;
    write_atomic(&active_vault_path(state), &data)
}

/// クライアント状態を export → シール → 原子的に書き出す。
/// 呼び出し側は `persist_lock` を保持していること。
fn seal_and_write(
    client: &Client,
    entropy: &[u8; 32],
    password: &str,
    path: &std::path::Path,
) -> Result<(), String> {
    let snapshot = client.export_state(entropy).map_err(|_| "export failed")?;
    let envelope = engine::wrap_envelope(&snapshot, &engine::app_data_to_cbor(&engine::AppData::new()));
    let data = Vault::seal(password.as_bytes(), &envelope).map_err(|_| "seal failed")?;
    write_atomic(path, &data)
}

/// Vault を原子的かつ永続的に置き換える(CLI の参照実装と同じ手順)。
///
/// - 一意な一時ファイルを新規作成のみで開く(同時実行で別の書き込みと混ざらない)
/// - Unix では 0600 で作成する(置き換えで他ユーザーに読める権限へ広がらない)
/// - 内容を fsync してから rename し、Unix では親ディレクトリも fsync する
///   (電源断で「rename は残ったが中身は未書き込み」になるのを防ぐ。中身が
///   失われるとラチェット位置が巻き戻り、鍵・ノンスの再利用につながる)
fn write_atomic(target: &std::path::Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    // 一意性はプロセス ID とナノ秒時刻で確保し、衝突時は create_new で失敗させる。
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let suffix = format!("{}-{nanos}", std::process::id());
    let mut name = target.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(format!(".{suffix}.tmp"));
    let tmp = target.with_file_name(name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("write failed".into());
    }
    if rename_durable(&tmp, target).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("rename failed".into());
    }
    #[cfg(unix)]
    {
        let parent = match target.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => std::path::Path::new("."),
        };
        // ここで失敗しても新しい内容は既に置き換わっている(耐久性だけが未確定)。
        // 呼び出し側が区別できるよう、専用のエラーにする。
        std::fs::File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(|_| DIR_SYNC_FAILED)?;
    }
    Ok(())
}

/// rename は成功したが、親ディレクトリの fsync(rename の永続化)に失敗した。
const DIR_SYNC_FAILED: &str = "dir sync failed";

/// rename を永続化まで行う(電源断で古い Vault が復活し、ラチェットが巻き戻って
/// メッセージ鍵・ノンスが再利用されるのを防ぐ)。
///
/// Windows: 同一ボリューム内の MoveFileExW は単なる名前変更で、
/// MOVEFILE_WRITE_THROUGH だけでは名前変更のメタデータの書き出しは保証されない。
/// そこで移動後に、置き換え先のファイルと親ディレクトリ(FILE_FLAG_BACKUP_SEMANTICS で
/// 開く)の両方に FlushFileBuffers をかける。NTFS ではメタデータの変更はジャーナルに
/// 順に記録され、フラッシュでジャーナルがそこまで書き出されるので、名前変更も
/// 確定する。どちらかのフラッシュに失敗したらエラーを返す(呼び出し側は送信しない)。
/// Unix では呼び出し側で親ディレクトリを fsync する。
#[cfg(windows)]
fn rename_durable(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let wide = |p: &std::path::Path| -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    };
    let (f, t) = (wide(from), wide(to));
    // SAFETY: f と t は NUL 終端した UTF-16 列で、呼び出しの間生存している。
    let ok = unsafe {
        MoveFileExW(
            f.as_ptr(),
            t.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // 置き換え先(新しい内容)と、その名前を持つディレクトリをフラッシュする。
    std::fs::OpenOptions::new()
        .write(true)
        .open(to)?
        .sync_all()?;
    let parent = match to.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    flush_dir_windows(parent)
}

/// ディレクトリのハンドルを開いて FlushFileBuffers をかける(Windows)。
#[cfg(windows)]
fn flush_dir_windows(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?
        .sync_all()
}

#[cfg(not(windows))]
fn rename_durable(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::rename(from, to)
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


/// リカバリーフレーズをテキストファイルに書き出す。
///
/// フレーズはオンボーディング中の pending にだけ存在するため、このコマンドは
/// アカウント作成の最初の画面でしか使えない(finalize 後は pending が破棄される)。
/// 利用者があとからフレーズを再表示・再エクスポートする手段は意図的にない。
#[tauri::command]
fn export_recovery_phrase(path: String, state: tauri::State<AppState>) -> Result<(), String> {
    ensure_single_instance(&state)?;
    let guard = state.pending.lock().map_err(|_| "lock poisoned")?;
    let pending = guard
        .as_ref()
        .ok_or("リカバリーフレーズのエクスポートはアカウント作成中だけです")?;
    if path.trim().is_empty() {
        return Err("保存先が選ばれていません".into());
    }
    // パストラバーサルの心配はない(利用者自身がダイアログで選んだ保存先)が、
    // 既存ファイルの silent な上書きは避ける。
    let out = std::path::Path::new(path.trim());
    if out.exists() {
        return Err("そのファイルは既に存在します。別の名前を選んでください".into());
    }
    let body = format!(
        "kamelio リカバリーフレーズ
         ========================
         
         このファイルはアカウントを復元する唯一の手段です。
         安全な場所に保管し、他人と共有しないでください。
         紙に書き写して保管することを推奨します。
         
         {}
",
        pending.recovery_phrase.as_str()
    );
    std::fs::write(out, body).map_err(|_| "ファイルを書き出せませんでした".into())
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
    if path.exists() {
        return Err("account exists".into());
    }
    match seal_and_write(&client, &entropy, &password, &path) {
        Ok(()) => {}
        // 新しい Vault は既に置かれている。ここで失敗扱いにすると、ディスク上には
        // アカウントがあるのに画面は先へ進めず、再試行も "account exists" になる。
        // まだ何も送信していないので、耐久性の未確定で巻き戻りの危険は生じない。
        Err(e) if e == DIR_SYNC_FAILED => {}
        Err(e) => return Err(e),
    }
    register_account(&state.vault_dir, &file, &hex);
    write_active_file(&state.vault_dir, &file);
    // 作成したアカウントがアクティブになる(サブアカウント追加は切り替えを兼ねる)。
    // それまでのアカウントの状態は永続化済みで、メモリ上の秘密は上書きでゼロ化される。
    bump_session(state);
    *state.app_data.lock().map_err(|_| "lock poisoned")? = engine::AppData::new();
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
    let client = Client::new(account, 5, 5);
    if let Err(e) = install_new_account(&state, client, entropy, password) {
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
    let client = Client::new(new.account, 5, 5);
    install_new_account(&state, client, entropy, password)
}

#[tauri::command(async)]
fn unlock(password: String, state: tauri::State<AppState>) -> Result<bool, String> {
    let password = Zeroizing::new(password);
    ensure_single_instance(&state)?;
    let _guard = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let path = active_vault_path(&state);
    let data = std::fs::read(&path).map_err(|_| "vault not found")?;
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
    let data = std::fs::read(&path).map_err(|_| "vault not found")?;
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
    match std::fs::remove_file(&path) {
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
    remove_stale_temp_files(&state.vault_dir, std::time::Duration::ZERO);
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

/// 書き込み途中のクラッシュで残った一時ファイル(古い暗号化スナップショット)を消す。
/// 残しておくと、手作業で戻された場合にラチェットが巻き戻る。
fn remove_stale_temp_files(dir: &std::path::Path, min_age: std::time::Duration) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // 旧版は "kamelio-vault.tmp" 固定名で書いていた。これも同じく古いスナップショット。
        // アカウントごとの Vault(kamelio-vault-<hex>.bin)の一時ファイルも対象。
        let is_temp = name.starts_with("kamelio-vault") && name.ends_with(".tmp");
        if !is_temp {
            continue;
        }
        // 別インスタンスが書き込み中の可能性があるので、十分古いものだけ消す。
        let old_enough = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= min_age);
        if old_enough {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::path::PathBuf::from("."));
            std::fs::create_dir_all(&dir).ok();
            // 専有と一時ファイルの掃除は ensure_single_instance がまとめて行う。
            let instance_lock = acquire_instance_lock(&dir).ok();
            if instance_lock.is_some() {
                remove_stale_temp_files(&dir, std::time::Duration::from_secs(600));
            }
            // アクティブな Vault の初期値: 前回のアクティブ → レジストリ先頭 → 既定名。
            let initial_vault = {
                let entries = read_registry(&dir);
                let active = read_active_file(&dir)
                    .filter(|f| entries.iter().any(|e| &e.file == f));
                let chosen = active
                    .or_else(|| entries.first().map(|e| e.file.clone()))
                    .unwrap_or_else(|| "kamelio-vault.bin".to_string());
                dir.join(chosen)
            };
            app.manage(AppState {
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
                vault_path: Mutex::new(initial_vault),
                vault_dir: dir.clone(),
            });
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
            engine::publish_post_cmd,
            engine::fetch_timeline,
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
            engine::set_node_hosting,
            engine::get_node_hosting,
        ])
        .run(tauri::generate_context!())
        .expect("error while running kamelio");
}
