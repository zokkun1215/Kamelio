//! 実行環境の差(デスクトップ・Android)を吸収する層。
//!
//! app.rs と engine/ はファイル・時刻・スレッド・ノード接続をここ経由で使う。
//! ブラウザ版(ui/src-web)は同じ名前・同じ型の関数を持つ別の実装を用意する
//! (ファイルは OPFS 上の仮想ファイル、通信は HTTP、スレッドは後回しのキュー)。

use kamelio_net::BoxedNodeClient;
use std::path::Path;

/// 単一インスタンスの保証に使うロック(保持している間有効)。
pub type InstanceLock = std::fs::File;

/// rename は成功したが、親ディレクトリの fsync(rename の永続化)に失敗した。
pub const DIR_SYNC_FAILED: &str = "dir sync failed";

/// 検証用の分離モード: 環境変数 `KAMELIO_DATA_DIR` でデータの保存先を差し替えたとき。
pub fn isolated_mode() -> bool {
    std::env::var_os("KAMELIO_DATA_DIR").is_some_and(|v| !v.is_empty())
}

/// バックグラウンド(非表示)のタブで始まった呼び出しか。ブラウザ版だけが true になり得る。
pub fn invocation_hidden() -> bool {
    false
}

/// seeds.txt 以外のシード(デスクトップには無い。ブラウザ版は配信元のノード)。
pub fn extra_seeds() -> Vec<String> {
    Vec::new()
}

/// 経過時間を測るための単調な時刻(ミリ秒。起点は任意)。
pub fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// 現在時刻(UNIX 秒)。
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn read(path: &Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}

pub fn read_to_string(path: &Path) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

/// 秘密でない小さなファイルの書き込み(原子性は簡易)。
pub fn write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, data)
}

pub fn remove(path: &Path) -> std::io::Result<()> {
    std::fs::remove_file(path)
}

pub fn exists(path: &Path) -> bool {
    path.exists()
}

/// ディレクトリ直下のファイル名。
pub fn list_dir_names(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect()
}

/// 利用者がダイアログで選んだ保存先に書き出す(既存ファイルは上書きしない)。
pub fn write_user_file(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    // リカバリーフレーズの書き出し(ルート鍵と等価な秘密)にも使う。Unix では
    // 他ユーザーに読まれないよう 0600 で作成する。
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                "そのファイルは既に存在します。別の名前を選んでください".to_string()
            } else {
                "ファイルを書き出せませんでした".to_string()
            }
        })?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|_| "ファイルを書き出せませんでした".to_string())
}

/// 別スレッドで実行する。スレッドを作れなければ false(閉包は破棄される)。
pub fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> bool {
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(f)
        .is_ok()
}

/// 接続が最初の要求まで通信しないか(ブラウザ版だけ true)。
pub const CONNECT_IS_LAZY: bool = false;

/// ネイティブ版は常に通信経路がある(ブラウザ版はゲートウェイ未確定などを判定する)。
pub fn node_route_available(_addr: &str) -> bool {
    true
}

/// 直前のノード RPC の応答時間(ミリ秒)。ネイティブは接続時に Connected(ms) で
/// 記録するためここでは None を返す(ブラウザ版のみ使用)。
pub fn last_rpc_rtt_ms() -> Option<u32> {
    None
}

/// 直通ノードへの接続の待ち時間。落ちたノードで受信・投稿を長く止めない(以前は 30 秒で、
/// 落ちたノードが 1 つ混ざるだけで操作のたびに待たされた)。
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6);

/// この実行環境で組み込み Tor(Arti)を使えるか(デスクトップ版のみ)。
pub const TOR_SUPPORTED: bool = cfg!(not(any(target_os = "android", target_os = "ios")));
/// Tor の準備がまだできていない(起動中・ブートストラップ中)。ノードの失敗として数えない。
pub const TOR_NOT_READY: &str = "tor not ready";
/// Tor 自体が使えない(ブートストラップ失敗・停止中など)。ノードの失敗ではない。
pub const TOR_UNAVAILABLE: &str = "tor unavailable";

/// 組み込み Tor の実行状態(UI 表示用)。
#[derive(Clone, Debug, serde::Serialize)]
pub struct TorRuntimeStatus {
    /// "stopped" / "starting" / "bootstrapping" / "ready" / "failed" / "unsupported"
    pub phase: String,
    /// ブートストラップの進捗(0〜100)。
    pub percent: u8,
}

/// clearnet(TCP 直通)でノードに接続する。
pub fn connect_clearnet(addr: &str) -> Result<BoxedNodeClient, String> {
    kamelio_net::NodeClient::connect_timeout(addr, CONNECT_TIMEOUT)
        .map_err(|_| "node unreachable".to_string())
        .map(|c| c.boxed())
}

/// 指定ノードの `/kamelio-node.json` を取得して運営者情報を返す(デスクトップ/Android)。
pub fn fetch_node_info(addr: &str) -> Option<kamelio_net::http::NodeInfo> {
    kamelio_net::http::fetch_node_info(addr)
}

/// Tor クライアントを(必要なら)起動する。実際のブートストラップはバックグラウンド。
pub fn tor_warmup(dir: &Path) {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    crate::tor::warmup(dir);
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = dir;
}

/// Tor を停止して Tor のバックグラウンド通信を止める(ロック・切替・無効化時)。
pub fn tor_stop() {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    crate::tor::stop();
}

/// Tor の現在の実行状態。
pub fn tor_status() -> TorRuntimeStatus {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        crate::tor::status()
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        TorRuntimeStatus {
            phase: "unsupported".into(),
            percent: 0,
        }
    }
}

/// Tor 経由でノードに接続する。Tor の準備ができるまでは接続せずエラーを返す。
pub fn connect_tor(addr: &str, dir: &Path) -> Result<BoxedNodeClient, String> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        crate::tor::connect_node(addr, dir)
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = (addr, dir);
        Err(TOR_UNAVAILABLE.to_string())
    }
}

/// Tor 経由でノードの `/kamelio-node.json` を取得する(運営者バッジ確認)。
pub fn fetch_node_info_tor(addr: &str, dir: &Path) -> Option<kamelio_net::http::NodeInfo> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        crate::tor::fetch_node_info(addr, dir)
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = (addr, dir);
        None
    }
}

/// データディレクトリのロックファイルを排他ロックする。
pub fn acquire_instance_lock(dir: &Path) -> Result<InstanceLock, String> {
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

/// 書き込み途中のクラッシュで残った一時ファイル(古い暗号化スナップショット)を消す。
/// 残しておくと、手作業で戻された場合にラチェットが巻き戻る。
pub fn remove_stale_temp_files(dir: &Path, min_age: std::time::Duration) {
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

/// Vault を原子的かつ永続的に置き換える(CLI の参照実装と同じ手順)。
///
/// - 一意な一時ファイルを新規作成のみで開く(同時実行で別の書き込みと混ざらない)
/// - Unix では 0600 で作成する(置き換えで他ユーザーに読める権限へ広がらない)
/// - 内容を fsync してから rename し、Unix では親ディレクトリも fsync する
///   (電源断で「rename は残ったが中身は未書き込み」になるのを防ぐ。中身が
///   失われるとラチェット位置が巻き戻り、鍵・ノンスの再利用につながる)
pub fn write_durable(target: &Path, data: &[u8]) -> Result<(), String> {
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
    match rename_durable(&tmp, target) {
        Ok(()) => {}
        // rename は成功したが置き換え後のフラッシュに失敗した(耐久性だけが未確定)。
        // 呼び出し側が区別できるよう、専用のエラーにする。
        Err(RenameError::SyncFailed) => return Err(DIR_SYNC_FAILED.into()),
        Err(RenameError::Failed) => {
            let _ = std::fs::remove_file(&tmp);
            return Err("rename failed".into());
        }
    }
    #[cfg(unix)]
    {
        let parent = match target.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        // ここで失敗しても新しい内容は既に置き換わっている(耐久性だけが未確定)。
        // 呼び出し側が区別できるよう、専用のエラーにする。
        std::fs::File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(|_| DIR_SYNC_FAILED)?;
    }
    Ok(())
}

/// rename の失敗区分。`SyncFailed` は rename 自体は成功して置換済み(耐久性の
/// 確定だけが失敗)であることを示す。
enum RenameError {
    Failed,
    SyncFailed,
}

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
fn rename_durable(from: &Path, to: &Path) -> Result<(), RenameError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let wide = |p: &Path| -> Vec<u16> {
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
        return Err(RenameError::Failed);
    }
    // 置き換え先(新しい内容)と、その名前を持つディレクトリをフラッシュする。
    std::fs::OpenOptions::new()
        .write(true)
        .open(to)
        .and_then(|f| f.sync_all())
        .map_err(|_| RenameError::SyncFailed)?;
    let parent = match to.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    flush_dir_windows(parent).map_err(|_| RenameError::SyncFailed)
}

/// ディレクトリのハンドルを開いて FlushFileBuffers をかける(Windows)。
#[cfg(windows)]
fn flush_dir_windows(dir: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?
        .sync_all()
}

#[cfg(not(windows))]
fn rename_durable(from: &Path, to: &Path) -> Result<(), RenameError> {
    std::fs::rename(from, to).map_err(|_| RenameError::Failed)
}
