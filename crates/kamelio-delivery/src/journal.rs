//! ノード状態の永続化(追記型ジャーナル)。
//!
//! メモリ上の `MailboxNode` に適用した変更を、1 件ずつファイルに追記する
//! (書き込みごとに `sync_data`)。起動時はジャーナルを先頭から再生して状態を
//! 復元し、期限切れを除いた生きている状態だけを新しいファイルに書き直す
//! (圧縮)。実行中もジャーナルが生きているデータより十分大きくなったら
//! 書き直す。全体を定期的にスナップショットする方式と違い、書き込み量は
//! 変更量に比例する(保管上限はエンベロープ 1 GiB + オブジェクト 256 MiB)。
//!
//! 記録しないもの(意図的):
//! - **チャレンジの MAC 鍵**: 起動ごとに新しく生成する。再起動前に発行された
//!   チャレンジはすべて MAC 不一致で無効になるので、捕獲済みの証明を再起動
//!   またぎで再利用(リプレイ)されることはない。
//! - **使用済みチャレンジの記録**: 上の理由で不要。鍵を保存して記録だけを
//!   周期的に保存すると、最後の保存以降に消費した記録がクラッシュで失われ、
//!   かえってリプレイの窓ができる。
//! - ピア表(ゴシップで再構築される)、取得順カウンタ(ノードローカルの方針)。
//!
//! 書き込みは追記だけをリクエスト処理中に行い、ディスクへの同期(`sync_data`)は
//! 専用スレッドがまとめて行う(グループコミット。既定 100 ms ごと)。リクエスト
//! ごとに同期すると、無認証の預け入れを連打するだけでノード全体(単一ロック)を
//! ディスクの同期速度まで落とせるため。代わりに、応答後〜次の同期までの
//! クラッシュでは直近の変更が失われうる(送信者は複数ノードに預けるので許容)。
//!
//! ファイルは先頭のマジック(`MAGIC`)で識別し、別形式のファイルは上書きしない。
//! 途中で壊れたジャーナルは、読めた分で復元したうえで元ファイルを `*.corrupt-*`
//! として退避してから書き直す(黙って捨てない)。
//!
//! 注意: ケイパビリティ(HMAC の鍵そのもの)を生値で含む。漏れると、その
//! メールボックスの暗号文の取得と削除ができる(内容は E2EE で守られる)。
//! Unix では 0600 で作成する。ジャーナルは信頼できるローカルファイルだが、
//! 破損・途中切れでも panic せず、壊れた位置で再生を止める。

use crate::node::{Caps, MailboxNode, MAX_BLOB_LEN};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// ジャーナルファイルの先頭 8 バイト(形式と版)。
pub const MAGIC: &[u8; 8] = b"KMJRNL\x00\x01";
/// 書き直し時にまとめて書く単位。
const WRITE_CHUNK: usize = 1024 * 1024;
/// グループコミットの間隔。
const SYNC_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// 1 レコードの最大長(最大のエンベロープ + 付帯情報)。
pub const MAX_RECORD_LEN: usize = MAX_BLOB_LEN + 64 * 1024;
/// 圧縮の目安: ジャーナルが「生きているデータ × 2 + この値」を超えたら書き直す。
const COMPACT_SLACK: u64 = 64 * 1024 * 1024;

const T_MAILBOX: u64 = 1;
const T_ENVELOPE: u64 = 2;
const T_REMOVE: u64 = 3;
const T_OBJECT: u64 = 4;
const T_ENVELOPE_META: u64 = 5;
const T_OBJECT_META: u64 = 6;
const T_OBJECT_QUARANTINE: u64 = 7;
const T_POST_IDENTITY: u64 = 8;

/// ジャーナルの 1 レコード(いずれも「適用後の状態」または取り除いた対象)。
pub(crate) enum Record<'a> {
    Mailbox {
        id: &'a [u8],
        caps: &'a Caps,
    },
    Envelope {
        mailbox: &'a [u8],
        blob: &'a [u8],
        deposited_at: u64,
        expires_at: u64,
    },
    Remove {
        mailbox: &'a [u8],
        ids: &'a [[u8; 32]],
    },
    Object {
        kind: u64,
        key: &'a [u8],
        version: u64,
        object: &'a [u8],
        expires_at: u64,
        /// 記録した時刻(再生時の受け入れ判定に使う)。
        at: u64,
    },
    /// 既存エンベロープの期限などだけの更新(同一内容の再預け入れ)。本体は書かない
    /// (同じ大きな暗号文の再送でジャーナルを膨らませられないように)。
    EnvelopeMeta {
        mailbox: &'a [u8],
        id: &'a [u8; 32],
        deposited_at: u64,
        expires_at: u64,
        /// 記録した時刻(再生時の受け入れ判定に使う)。
        at: u64,
    },
    /// 既存オブジェクトの版・期限だけの更新(同一内容の再公開)。
    ObjectMeta {
        kind: u64,
        key: &'a [u8],
        version: u64,
        expires_at: u64,
        /// 記録した時刻(再生時の受け入れ判定に使う)。
        at: u64,
    },
    /// 既存オブジェクトの隔離状態の更新(配信拒否。本体は書かない)。
    ObjectQuarantine {
        kind: u64,
        key: &'a [u8],
        quarantined: bool,
    },
    /// 投稿キー→同一性(著者‖端末‖投稿ID)の対応。削除の印は中身から同一性を
    /// 復元できないため、post_id 拒否と印の認可のために保存する。
    PostIdentity {
        key: &'a [u8],
        identity: &'a [u8; 80],
    },
}

/// 開いているジャーナル。
pub struct Journal {
    file: Option<std::fs::File>,
    path: PathBuf,
    /// ファイルの正しい長さ(最後に書き終えたレコードの終端)。
    bytes: u64,
    /// 追記に失敗して整合を取り戻せなかった。次の機会に全体を書き直す。
    needs_rewrite: bool,
    /// 同期スレッドと共有する状態。
    sync: Arc<SyncShared>,
    /// 直近に書き直しに失敗した時刻。失敗が続く間(ディスク満杯など)、
    /// リクエストのたびに全体の書き直しを試みないよう間隔を空ける。
    last_failed_compaction: Option<std::time::Instant>,
    /// 直近に書き直した時刻。
    last_compaction: std::time::Instant,
}

/// 書き直しに失敗した後、次に試すまでの間隔。
const COMPACT_RETRY: std::time::Duration = std::time::Duration::from_secs(60);
/// サイズを理由とする書き直しの最短間隔。書き直しはノードのロックを保持したまま
/// 生きているデータ全体を書くので、無認証の預け入れ・削除の繰り返しで頻発させ
/// られないよう間隔を空ける(その間ジャーナルは伸びるが、伸びは流入量に比例)。
const COMPACT_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// 同期スレッドとの共有状態。
struct SyncShared {
    /// 同期用に複製したファイルハンドル(圧縮で差し替わる)。
    handle: Mutex<Option<std::fs::File>>,
    /// 未同期の書き込みがある。
    dirty: AtomicBool,
    /// 書いたレコードの通し番号(追記ごとに増える)。
    written: std::sync::atomic::AtomicU64,
    /// 同期済みの通し番号と、その更新を待つ条件変数。
    synced: Mutex<u64>,
    synced_cv: std::sync::Condvar,
}

impl SyncShared {
    fn flush(&self) {
        if self.dirty.swap(false, Ordering::SeqCst) {
            let target = self.written.load(Ordering::SeqCst);
            let ok = self
                .handle
                .lock()
                .ok()
                .and_then(|h| h.as_ref().map(|f| f.sync_data().is_ok()))
                .unwrap_or(false);
            if ok {
                if let Ok(mut s) = self.synced.lock() {
                    *s = (*s).max(target);
                }
                self.synced_cv.notify_all();
            } else {
                // 次の周期で再試行する。
                self.dirty.store(true, Ordering::SeqCst);
            }
        }
    }
}

/// 「ここまでのレコードがディスクに同期されるまで待つ」ための札。
///
/// ノードのロックを手放してから待つ(同期を待つ間、他のリクエストを止めない)。
/// 同期はグループコミットのスレッドが行うので、同時に来た登録はまとめて 1 回の
/// 同期で済む。
pub struct SyncTicket {
    shared: Arc<SyncShared>,
    seq: u64,
}

impl SyncTicket {
    /// 同期を待つ。期限内に同期されたら true。
    pub fn wait(&self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let Ok(mut synced) = self.shared.synced.lock() else {
            return false;
        };
        while *synced < self.seq {
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            match self.shared.synced_cv.wait_timeout(synced, deadline - now) {
                Ok((g, _)) => synced = g,
                Err(_) => return false,
            }
        }
        true
    }
}

/// 同期スレッド。ジャーナルが破棄されたら(弱参照が切れたら)終わる。
fn spawn_syncer(shared: &Arc<SyncShared>) {
    let weak = Arc::downgrade(shared);
    let _ = std::thread::Builder::new()
        .name("kamelio-journal-sync".into())
        .spawn(move || loop {
            std::thread::sleep(SYNC_INTERVAL);
            match weak.upgrade() {
                Some(s) => s.flush(),
                None => break,
            }
        });
}

fn encode_record(rec: &Record<'_>) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    use kamelio_cbor::Value;
    let v = match rec {
        Record::Mailbox { id, caps } => Value::map(vec![
            ("t", Value::Uint(T_MAILBOX)),
            ("id", Value::bytes(id.to_vec())),
            ("r", Value::bytes(caps.read.to_vec())),
            ("a", Value::bytes(caps.ack.to_vec())),
            ("d", Value::bytes(caps.delete.to_vec())),
        ]),
        Record::Envelope {
            mailbox,
            blob,
            deposited_at,
            expires_at,
        } => Value::map(vec![
            ("t", Value::Uint(T_ENVELOPE)),
            ("m", Value::bytes(mailbox.to_vec())),
            ("b", Value::bytes(blob.to_vec())),
            ("at", Value::Uint(*deposited_at)),
            ("exp", Value::Uint(*expires_at)),
        ]),
        Record::Remove { mailbox, ids } => Value::map(vec![
            ("t", Value::Uint(T_REMOVE)),
            ("m", Value::bytes(mailbox.to_vec())),
            (
                "ids",
                Value::Array(ids.iter().map(|i| Value::bytes(i.to_vec())).collect()),
            ),
        ]),
        Record::Object {
            kind,
            key,
            version,
            object,
            expires_at,
            at,
        } => Value::map(vec![
            ("t", Value::Uint(T_OBJECT)),
            ("k", Value::Uint(*kind)),
            ("key", Value::bytes(key.to_vec())),
            ("v", Value::Uint(*version)),
            ("o", Value::bytes(object.to_vec())),
            ("exp", Value::Uint(*expires_at)),
            ("at", Value::Uint(*at)),
        ]),
        Record::EnvelopeMeta {
            mailbox,
            id,
            deposited_at,
            expires_at,
            at,
        } => Value::map(vec![
            ("t", Value::Uint(T_ENVELOPE_META)),
            ("m", Value::bytes(mailbox.to_vec())),
            ("id", Value::bytes(id.to_vec())),
            ("at", Value::Uint(*deposited_at)),
            ("exp", Value::Uint(*expires_at)),
            ("w", Value::Uint(*at)),
        ]),
        Record::ObjectMeta {
            kind,
            key,
            version,
            expires_at,
            at,
        } => Value::map(vec![
            ("t", Value::Uint(T_OBJECT_META)),
            ("k", Value::Uint(*kind)),
            ("key", Value::bytes(key.to_vec())),
            ("v", Value::Uint(*version)),
            ("exp", Value::Uint(*expires_at)),
            ("w", Value::Uint(*at)),
        ]),
        Record::ObjectQuarantine {
            kind,
            key,
            quarantined,
        } => Value::map(vec![
            ("t", Value::Uint(T_OBJECT_QUARANTINE)),
            ("k", Value::Uint(*kind)),
            ("key", Value::bytes(key.to_vec())),
            ("q", Value::Uint(u64::from(*quarantined))),
        ]),
        Record::PostIdentity { key, identity } => Value::map(vec![
            ("t", Value::Uint(T_POST_IDENTITY)),
            ("key", Value::bytes(key.to_vec())),
            ("id", Value::bytes(identity.to_vec())),
        ]),
    };
    // ケイパビリティを含むので、エンコード結果はゼロ化つきで扱う。
    let v = zeroize::Zeroizing::new(v);
    kamelio_cbor::encode_secret(&v)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "journal encode"))
}

fn frame(rec: &Record<'_>) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let payload = encode_record(rec)?;
    if payload.len() > MAX_RECORD_LEN {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "record too large"));
    }
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(4 + payload.len()));
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn b32(v: &kamelio_cbor::Value, key: &str) -> Option<[u8; 32]> {
    v.get_bytes(key)?.try_into().ok()
}

/// 1 レコードを状態に適用する。形式が不正なら false(再生を止める)。
fn apply(node: &mut MailboxNode, v: &kamelio_cbor::Value, now: u64) -> bool {
    match v.get_uint("t") {
        Some(T_MAILBOX) => {
            let (Some(id), Some(r), Some(a), Some(d)) =
                (v.get_bytes("id"), v.get_bytes("r"), v.get_bytes("a"), v.get_bytes("d"))
            else {
                return false;
            };
            if r.len() != 32 || a.len() != 32 || d.len() != 32 {
                return false;
            }
            // 平文の一時配列を作らず、破棄時にゼロ化される Caps へ直接写す。
            let mut caps = Caps {
                read: [0u8; 32],
                ack: [0u8; 32],
                delete: [0u8; 32],
            };
            caps.read.copy_from_slice(r);
            caps.ack.copy_from_slice(a);
            caps.delete.copy_from_slice(d);
            node.restore_mailbox(id, caps);
            true
        }
        Some(T_ENVELOPE) => {
            let (Some(m), Some(b), Some(at), Some(exp)) = (
                v.get_bytes("m"),
                v.get_bytes("b"),
                v.get_uint("at"),
                v.get_uint("exp"),
            ) else {
                return false;
            };
            // 期限はまだ見ない: 後続の期限延長レコードで延びることがある。
            // 再生の最後に期限切れをまとめて捨てる。
            node.restore_envelope(m, b.to_vec(), at, exp, now);
            true
        }
        Some(T_REMOVE) => {
            let (Some(m), Some(items)) = (v.get_bytes("m"), v.get("ids").and_then(|x| x.as_array()))
            else {
                return false;
            };
            let ids: Vec<[u8; 32]> = items
                .iter()
                .filter_map(|i| i.as_bytes().and_then(|b| b.try_into().ok()))
                .collect();
            node.restore_remove(m, &ids);
            true
        }
        Some(T_OBJECT) => {
            let (Some(kind), Some(key), Some(ver), Some(obj), Some(exp)) = (
                v.get_uint("k"),
                v.get_bytes("key"),
                v.get_uint("v"),
                v.get_bytes("o"),
                v.get_uint("exp"),
            ) else {
                return false;
            };
            let at = v.get_uint("at").unwrap_or(0);
            node.objects.restore(kind, key, ver, obj.to_vec(), exp, at, now);
            // 版 1 の投稿は中身から同一性を戻す(古いジャーナルにも対応)。
            // 削除の印は中身に同一性が無いので、直前の対応を残す。
            node.restore_post_object_identity(key, ver, obj);
            true
        }
        Some(T_ENVELOPE_META) => {
            let (Some(m), Some(id), Some(deposited_at), Some(exp)) =
                (v.get_bytes("m"), b32(v, "id"), v.get_uint("at"), v.get_uint("exp"))
            else {
                return false;
            };
            // `w` は記録した時刻。旧形式には無いので 0 として再生時刻基準で扱う。
            let write_at = v.get_uint("w").unwrap_or(0);
            node.restore_envelope_meta(m, &id, deposited_at, exp, write_at, now);
            true
        }
        Some(T_OBJECT_META) => {
            let (Some(kind), Some(key), Some(ver), Some(exp)) = (
                v.get_uint("k"),
                v.get_bytes("key"),
                v.get_uint("v"),
                v.get_uint("exp"),
            ) else {
                return false;
            };
            // `w` は記録した時刻。書き戻しの時計が少し巻き戻っていても、記録時点で
            // 有効だった更新は適用し、期限は再生時刻 + 上限へ丸める(遠未来は無期限にしない)。
            let write_at = v.get_uint("w").unwrap_or(0);
            let cap = now.saturating_add(crate::objects::MAX_OBJECT_TTL_SECS);
            let applied = if write_at == 0 {
                // 旧形式(記録時刻なし): 再生時刻より後に期限があるものだけ適用する。
                (exp > now).then_some(exp.min(cap))
            } else {
                (exp > write_at).then_some(exp.min(cap))
            };
            if let Some(exp) = applied {
                node.objects.restore_meta(kind, key, ver, exp);
            }
            true
        }
        Some(T_OBJECT_QUARANTINE) => {
            let (Some(kind), Some(key), Some(q)) = (
                v.get_uint("k"),
                v.get_bytes("key"),
                v.get_uint("q"),
            ) else {
                return false;
            };
            if q > 1 {
                return false;
            }
            node.objects.restore_quarantine(kind, key, q != 0);
            true
        }
        Some(T_POST_IDENTITY) => {
            let (Some(key), Some(id)) = (v.get_bytes("key"), v.get_bytes("id")) else {
                return false;
            };
            if key.len() != 56 || id.len() != 80 {
                return false;
            }
            let mut identity = [0u8; 80];
            identity.copy_from_slice(id);
            node.restore_post_identity(key, &identity);
            true
        }
        _ => false,
    }
}

/// 再生の結果。
#[derive(Debug, PartialEq)]
enum ReplayEnd {
    /// ファイルが無い・空・最後まで読めた。
    Clean,
    /// 途中で壊れたレコードに当たって止まった(それより前は復元済み)。
    Damaged,
}

/// ジャーナルを再生する。壊れたレコード・途中で切れた末尾に当たったら
/// そこで止める(それより前の状態は使う)。先頭がジャーナルのマジックで
/// ない(別のファイルを指している)場合はエラーにして、何も上書きしない。
fn replay(path: &Path, node: &mut MailboxNode, now: u64) -> std::io::Result<ReplayEnd> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ReplayEnd::Clean),
        Err(e) => return Err(e),
    };
    let total = file.metadata()?.len();
    if total == 0 {
        return Ok(ReplayEnd::Clean);
    }
    // 標準のバッファ(破棄時にゼロ化されない)にケイパビリティを残さないよう、
    // ファイルから直接ゼロ化つきのバッファへ読む。
    let mut r = file;
    let mut magic = [0u8; 8];
    if r.read_exact(&mut magic).is_err() || &magic != MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a kamelio node journal (refusing to overwrite)",
        ));
    }
    let mut pos = MAGIC.len() as u64;
    loop {
        if pos == total {
            return Ok(ReplayEnd::Clean);
        }
        let mut len_buf = [0u8; 4];
        if r.read_exact(&mut len_buf).is_err() {
            return Ok(ReplayEnd::Damaged);
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_RECORD_LEN {
            return Ok(ReplayEnd::Damaged);
        }
        let mut payload = zeroize::Zeroizing::new(vec![0u8; len]);
        if r.read_exact(&mut payload).is_err() {
            return Ok(ReplayEnd::Damaged);
        }
        let Ok(v) = kamelio_cbor::decode_secret_with_limits(&payload, MAX_RECORD_LEN, 8) else {
            return Ok(ReplayEnd::Damaged);
        };
        if !apply(node, &v, now) {
            return Ok(ReplayEnd::Damaged);
        }
        pos += 4 + len as u64;
    }
}

/// 生きている状態を一時ファイルに書き、原子的に置き換える。
fn write_compacted(path: &Path, node: &MailboxNode, now: u64) -> std::io::Result<u64> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "journal".into());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!("{name}.{}.{nanos}.tmp", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = (|| -> std::io::Result<u64> {
        let mut f = opts.open(&tmp)?;
        f.write_all(MAGIC)?;
        let mut total = MAGIC.len() as u64;
        // ケイパビリティを含むので、標準のバッファ(破棄時にゼロ化されない)を使わず、
        // ゼロ化つきの自前バッファにまとめて書く。
        let mut chunk: zeroize::Zeroizing<Vec<u8>> =
            zeroize::Zeroizing::new(Vec::with_capacity(WRITE_CHUNK));
        node.for_each_live_record(now, |rec| {
            let fr = frame(rec)?;
            chunk.extend_from_slice(&fr);
            total += fr.len() as u64;
            if chunk.len() >= WRITE_CHUNK {
                f.write_all(&chunk)?;
                zeroize::Zeroize::zeroize(&mut *chunk);
            }
            Ok(())
        })?;
        f.write_all(&chunk)?;
        f.sync_all()?;
        Ok(total)
    })();
    let total = match written {
        Ok(t) => t,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(total)
}

fn open_append(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    // 新しく作られた(空の)ファイルなら先頭にマジックを書く(無いと次回の起動で
    // 別形式のファイルとして拒否される)。
    if f.metadata()?.len() == 0 {
        f.write_all(MAGIC)?;
    }
    Ok(f)
}

/// 前回のクラッシュで残った書き直し途中の一時ファイルを消し、退避した壊れた
/// ジャーナルは新しい方から `MAX_CORRUPT_BACKUPS` 個だけ残す(いずれも
/// ケイパビリティを含み、放置するとディスクを圧迫し秘密も残り続ける)。
fn remove_leftovers(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return;
    };
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let name = name.to_string_lossy().into_owned();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut corrupt: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for e in entries.flatten() {
        let f = e.file_name().to_string_lossy().into_owned();
        let Some(rest) = f.strip_prefix(&format!("{name}.")) else {
            continue;
        };
        let modified = e
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        if rest.ends_with(".tmp") {
            // 別プロセスが書き込み中の可能性を考え、十分古いものだけ。
            if modified.elapsed().is_ok_and(|age| age > std::time::Duration::from_secs(600)) {
                let _ = std::fs::remove_file(e.path());
            }
        } else if rest.starts_with("corrupt-") {
            corrupt.push((modified, e.path()));
        }
    }
    corrupt.sort_by_key(|b| std::cmp::Reverse(b.0));
    for (_, p) in corrupt.into_iter().skip(MAX_CORRUPT_BACKUPS) {
        let _ = std::fs::remove_file(p);
    }
}

/// 退避した壊れたジャーナルを残す数。
const MAX_CORRUPT_BACKUPS: usize = 2;

impl Journal {
    fn new(file: std::fs::File, path: PathBuf, bytes: u64) -> Journal {
        let sync = Arc::new(SyncShared {
            handle: Mutex::new(file.try_clone().ok()),
            dirty: AtomicBool::new(false),
            written: std::sync::atomic::AtomicU64::new(0),
            synced: Mutex::new(0),
            synced_cv: std::sync::Condvar::new(),
        });
        spawn_syncer(&sync);
        Journal {
            file: Some(file),
            path,
            bytes,
            needs_rewrite: false,
            sync,
            last_failed_compaction: None,
            last_compaction: std::time::Instant::now(),
        }
    }

    fn set_file(&mut self, file: Option<std::fs::File>) {
        if let Ok(mut h) = self.sync.handle.lock() {
            *h = file.as_ref().and_then(|f| f.try_clone().ok());
        }
        self.file = file;
    }

    /// 1 件追記する(同期は同期スレッドがまとめて行う)。
    ///
    /// 書き込みが途中で失敗したら、ファイルを最後の正しい長さに切り詰めて
    /// 壊れた断片を残さない(残すと、後続のレコードが再生時にすべて失われる)。
    /// 切り詰めにも失敗したら、次の機会に全体を書き直す。
    pub(crate) fn append(&mut self, rec: &Record<'_>) -> std::io::Result<()> {
        let fr = frame(rec)?;
        if self.file.is_none() {
            // 圧縮後の開き直しに失敗していた。もう一度だけ試す。
            match open_append(&self.path) {
                Ok(f) => {
                    self.bytes = f.metadata().map(|m| m.len()).unwrap_or(self.bytes);
                    self.set_file(Some(f));
                }
                Err(e) => {
                    return Err(e);
                }
            }
        }
        if self.needs_rewrite {
            return Err(std::io::Error::other("journal needs rewrite"));
        }
        let Some(f) = self.file.as_mut() else {
            return Err(std::io::Error::other("journal closed"));
        };
        if let Err(e) = f.write_all(&fr) {
            // 断片を切り詰める(残すと後続レコードが再生で失われる)。成否に関わらず、
            // このレコードはメモリにだけ反映されているので、次の機会に生きている状態
            // 全体を書き直す(登録が消えて公開 ID が第三者に取られるのを防ぐ)。
            let _ = f.set_len(self.bytes);
            self.needs_rewrite = true;
            return Err(e);
        }
        self.bytes = self.bytes.saturating_add(fr.len() as u64);
        self.sync.written.fetch_add(1, Ordering::SeqCst);
        self.sync.dirty.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// 直近に追記したレコードまでの同期を待つ札。
    pub(crate) fn ticket(&self) -> SyncTicket {
        SyncTicket {
            shared: Arc::clone(&self.sync),
            seq: self.sync.written.load(Ordering::SeqCst),
        }
    }

    pub(crate) fn needs_compaction(&self, live_bytes: usize) -> bool {
        if self
            .last_failed_compaction
            .is_some_and(|t| t.elapsed() < COMPACT_RETRY)
        {
            return false;
        }
        if self.needs_rewrite {
            return true;
        }
        self.last_compaction.elapsed() >= COMPACT_MIN_INTERVAL
            && self.bytes > (live_bytes as u64).saturating_mul(2).saturating_add(COMPACT_SLACK)
    }

    /// 生きている状態だけで書き直す。置き換え前に旧ファイルを閉じる(Windows で
    /// 開いたままのファイルは置き換えられないことがあるため)。開き直しに失敗したら
    /// 次の追記で再試行する。
    pub(crate) fn compact(&mut self, node: &MailboxNode, now: u64) -> std::io::Result<()> {
        // 閉じる前に未同期分を書き出しておく(書き直しに失敗した場合に備える)。
        self.sync.flush();
        self.set_file(None);
        let result = write_compacted(&self.path, node, now);
        match open_append(&self.path) {
            Ok(f) => {
                self.bytes = match &result {
                    Ok(total) => *total,
                    Err(_) => f.metadata().map(|m| m.len()).unwrap_or(self.bytes),
                };
                self.set_file(Some(f));
                self.needs_rewrite = result.is_err() && self.needs_rewrite;
            }
            Err(e) => {
                // 書き直し自体が成功して on-disk が正本なら、開き直しだけの失敗で
                // needs_rewrite を立てない(次の append で再オープンできる)。
                if result.is_ok() {
                    self.needs_rewrite = false;
                }
                self.last_failed_compaction = Some(std::time::Instant::now());
                return Err(e);
            }
        }
        self.last_failed_compaction = if result.is_err() {
            Some(std::time::Instant::now())
        } else {
            None
        };
        self.last_compaction = std::time::Instant::now();
        result.map(|_| ())
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        // 終了時は未同期分を書き出す。
        self.sync.flush();
    }
}

fn corrupt_backup_path(path: &Path, nanos: u128) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "journal".into());
    path.with_file_name(format!("{name}.corrupt-{nanos}"))
}

/// 壊れたジャーナルを退避する。元のファイルは置き換えが成功するまで残す
/// (退避してから書き直す途中で落ちても元の状態を失わない)。
fn backup_corrupt(path: &Path) -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let backup = corrupt_backup_path(path, nanos);
    if std::fs::hard_link(path, &backup).is_ok() {
        return Ok(backup);
    }
    // ハードリンクできない環境では専用パーミッションで複製する。
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut src = std::fs::File::open(path)?;
    let mut dst = opts.open(&backup)?;
    std::io::copy(&mut src, &mut dst)?;
    dst.sync_all()?;
    Ok(backup)
}

/// パスが消えているが壊れたジャーナルの退避が残っている場合、最新のものを復旧の
/// 手がかりとして返す。退避しか残っていない状態で空の新規ジャーナルを作らない。
fn latest_corrupt_backup(path: &Path) -> Option<PathBuf> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name()?.to_string_lossy().into_owned();
    let prefix = format!("{name}.corrupt-");
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let f = e.file_name().to_string_lossy().into_owned();
        if !f.starts_with(&prefix) {
            continue;
        }
        let modified = e
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(t, _)| modified > *t) {
            best = Some((modified, e.path()));
        }
    }
    best.map(|(_, p)| p)
}

fn copy_private(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut src = std::fs::File::open(from)?;
    let mut dst = opts.open(to)?;
    std::io::copy(&mut src, &mut dst)?;
    dst.sync_all()
}

/// ジャーナルからノードを復元し、以後の変更を記録するように開く。
///
/// 期限切れは捨て、生きている状態だけでジャーナルを書き直してから追記を始める。
/// チャレンジ鍵は新しく生成される(再起動前のチャレンジ・証明はすべて無効)。
pub fn open_node(path: &Path, now: u64) -> std::io::Result<MailboxNode> {
    let mut node = MailboxNode::new();
    let mut existed = path.exists();
    if !existed {
        // 旧版で退避後に書き直しへ失敗した場合、退避だけが残っている。空の新規
        // ジャーナルで上書きせず、最新の退避から復旧を試みる。
        if let Some(backup) = latest_corrupt_backup(path) {
            copy_private(&backup, path)?;
            existed = true;
        }
    }
    if replay(path, &mut node, now)? == ReplayEnd::Damaged {
        // 読めなかった残りを黙って捨てない。元を退避してから置き換える
        // (退避と置き換えの間に落ちても元のファイルが残る)。
        backup_corrupt(path)?;
    }
    node.purge_expired_now(now);
    node.objects.purge_expired_now(now);
    let bytes = write_compacted(path, &node, now)?;
    let file = open_append(path)?;
    if existed {
        // 正常なジャーナルだと確認できた後でだけ、古い一時ファイル・退避を整理する。
        remove_leftovers(path);
    }
    node.attach_journal(Journal::new(file, path.to_path_buf(), bytes));
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kamelio_core::mailbox::{self, MailboxOp, ProofRequest};
    use kamelio_crypto::mac::HMAC_LEN;

    fn tmp_path(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kamelio-journal-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("node.journal")
    }

    fn caps(master: &[u8; 32], mbox: &[u8]) -> Caps {
        Caps {
            read: *mailbox::derive_capability(master, b"node-1", mbox, MailboxOp::Read).unwrap(),
            ack: *mailbox::derive_capability(master, b"node-1", mbox, MailboxOp::Ack).unwrap(),
            delete: *mailbox::derive_capability(master, b"node-1", mbox, MailboxOp::Delete).unwrap(),
        }
    }

    fn prove(master: &[u8; 32], mbox: &[u8], req: ProofRequest<'_>, ch: &[u8; 32], exp: u64) -> [u8; HMAC_LEN] {
        let cap = mailbox::derive_capability(master, b"node-1", mbox, req.capability()).unwrap();
        mailbox::prove(&cap, mbox, &req, ch, exp)
    }

    fn fetch_count(node: &mut MailboxNode, master: &[u8; 32], mbox: &[u8], now: u64) -> usize {
        let (ch, exp) = node.issue_challenge(now);
        let p = prove(master, mbox, ProofRequest::Read, &ch, exp);
        node.fetch(mbox, &ch, exp, &p, now).unwrap().len()
    }

    #[test]
    fn state_survives_restart() {
        let path = tmp_path("restart");
        let master = [7u8; 32];
        let mbox = b"mbox-1".to_vec();
        let now = 1_000_000;
        let (id_a, id_b);
        {
            let mut node = open_node(&path, now).unwrap();
            node.register(&mbox, caps(&master, &mbox), None, now).unwrap();
            id_a = node.deposit(&mbox, b"aaa".to_vec(), now, now + 3600).unwrap();
            id_b = node.deposit(&mbox, b"bbb".to_vec(), now, now + 3600).unwrap();
            // a を受領確認(削除)。
            let (ch, exp) = node.issue_challenge(now);
            let p = prove(&master, &mbox, ProofRequest::Ack(&[id_a]), &ch, exp);
            assert_eq!(node.ack(&mbox, &[id_a], &ch, exp, &p, now).unwrap(), 1);
            node.put_object(4, &[1u8; 56], 1, b"post".to_vec(), now + 3600, now, true).unwrap();
        }
        let mut node = open_node(&path, now + 10).unwrap();
        // b だけが残る。
        let (ch, exp) = node.issue_challenge(now + 10);
        let p = prove(&master, &mbox, ProofRequest::Read, &ch, exp);
        let envs = node.fetch(&mbox, &ch, exp, &p, now + 10).unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].id, id_b);
        assert_eq!(node.objects.get(4, &[1u8; 56], now + 10).unwrap().1, b"post".to_vec());
        // 復元後もジャーナルは続く(さらに再起動しても同じ)。
        node.deposit(&mbox, b"ccc".to_vec(), now + 10, now + 3600).unwrap();
        drop(node);
        let mut node = open_node(&path, now + 20).unwrap();
        assert_eq!(fetch_count(&mut node, &master, &mbox, now + 20), 2);
    }

    #[test]
    fn challenges_from_before_restart_are_invalid() {
        let path = tmp_path("replay");
        let master = [9u8; 32];
        let mbox = b"mbox-r".to_vec();
        let now = 2_000_000;
        let (ch, exp) = {
            let mut node = open_node(&path, now).unwrap();
            node.register(&mbox, caps(&master, &mbox), None, now).unwrap();
            node.deposit(&mbox, b"x".to_vec(), now, now + 3600).unwrap();
            node.issue_challenge(now)
        };
        // 再起動前に発行されたチャレンジ(とそれで作った証明)は、新しいチャレンジ鍵で無効。
        let mut node = open_node(&path, now + 1).unwrap();
        let p = prove(&master, &mbox, ProofRequest::Read, &ch, exp);
        assert!(node.fetch(&mbox, &ch, exp, &p, now + 1).is_err());
        assert_eq!(fetch_count(&mut node, &master, &mbox, now + 1), 1);
    }

    #[test]
    fn expired_entries_are_dropped_at_load() {
        let path = tmp_path("expiry");
        let master = [3u8; 32];
        let mbox = b"mbox-e".to_vec();
        let now = 3_000_000;
        {
            let mut node = open_node(&path, now).unwrap();
            node.register(&mbox, caps(&master, &mbox), None, now).unwrap();
            node.deposit(&mbox, b"short".to_vec(), now, now + 10).unwrap();
            node.deposit(&mbox, b"long".to_vec(), now, now + 3600).unwrap();
            node.put_object(1, &[1u8; 32], 1, b"v".to_vec(), now + 10, now, false).unwrap();
        }
        let mut node = open_node(&path, now + 100).unwrap();
        assert_eq!(fetch_count(&mut node, &master, &mbox, now + 100), 1);
        assert!(node.objects.get(1, &[1u8; 32], now + 100).is_none());
    }

    #[test]
    fn corrupt_or_truncated_tail_keeps_earlier_records() {
        let path = tmp_path("corrupt");
        let master = [5u8; 32];
        let mbox = b"mbox-c".to_vec();
        let now = 4_000_000;
        {
            let mut node = open_node(&path, now).unwrap();
            node.register(&mbox, caps(&master, &mbox), None, now).unwrap();
            node.deposit(&mbox, b"keep".to_vec(), now, now + 3600).unwrap();
        }
        // 書き込み途中のクラッシュを模して、壊れた末尾を足す。
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&[0, 0, 0, 50, 1, 2, 3]).unwrap(); // 長さ 50 なのに 3 バイトしかない
        }
        let mut node = open_node(&path, now + 1).unwrap();
        assert_eq!(fetch_count(&mut node, &master, &mbox, now + 1), 1);
        // 巨大な長さ・ごみでも panic しない。
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&[0xff, 0xff, 0xff, 0xff]).unwrap();
        }
        let mut node = open_node(&path, now + 2).unwrap();
        assert_eq!(fetch_count(&mut node, &master, &mbox, now + 2), 1);
        drop(node);
        // 壊れていた元ファイルは退避されている(黙って捨てない)。
        let dir = path.parent().unwrap();
        let kept = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
            .count();
        assert!(kept >= 1);
    }

    #[test]
    fn replay_with_backward_clock_preserves_objects_and_extensions() {
        let path = tmp_path("backward");
        let master = [4u8; 32];
        let mbox = b"mbox-bw".to_vec();
        let t = 10_000_000;
        let obj_key = [2u8; 56];
        let ext_key = [3u8; 56];
        let blob_a = b"env-a".to_vec();
        let blob_b = b"env-b".to_vec();
        let max_obj = crate::objects::MAX_OBJECT_TTL_SECS;
        let max_env = crate::node::MAX_ENVELOPE_TTL_SECS;
        {
            let mut node = open_node(&path, t).unwrap();
            node.register(&mbox, caps(&master, &mbox), None, t).unwrap();
            // 記録時刻 t で最大 TTL のオブジェクト。
            node.put_object(4, &obj_key, 1, b"obj".to_vec(), t + max_obj, t, true)
                .unwrap();
            // 短い期限で置いた後に最大 TTL へ延長したオブジェクト(ObjectMeta)。
            node.put_object(4, &ext_key, 1, b"ext".to_vec(), t + 1000, t, true)
                .unwrap();
            node.put_object(4, &ext_key, 1, b"ext".to_vec(), t + max_obj, t, true)
                .unwrap();
            // 記録時刻 t で最大 TTL のエンベロープ。
            node.deposit(&mbox, blob_a.clone(), t, t + max_env).unwrap();
            // 短い期限の後に最大 TTL へ延長したエンベロープ(EnvelopeMeta)。
            node.deposit(&mbox, blob_b.clone(), t, t + 1000).unwrap();
            node.deposit(&mbox, blob_b.clone(), t, t + max_env).unwrap();
        }
        // 時計が 1 秒巻き戻った状態で再生しても、記録時点で有効だったものが残る。
        let rolled = t - 1;
        let mut node = open_node(&path, rolled).unwrap();
        assert!(node.objects.get(4, &obj_key, rolled).is_some());
        let ext = node.objects.get(4, &ext_key, rolled).unwrap();
        assert_eq!(ext.1, b"ext".to_vec());
        let ext_stored = node.objects.stored(4, &ext_key).unwrap();
        assert!(
            ext_stored.expires_at > rolled + 1000,
            "ObjectMeta extension must survive replay"
        );
        assert!(ext_stored.expires_at <= rolled + max_obj);
        let (ch, exp) = node.issue_challenge(rolled);
        let p = prove(&master, &mbox, ProofRequest::Read, &ch, exp);
        let envs = node.fetch(&mbox, &ch, exp, &p, rolled).unwrap();
        assert!(envs.iter().any(|e| e.blob == blob_a));
        let b_env = envs.iter().find(|e| e.blob == blob_b).unwrap();
        assert!(
            b_env.expires_at > rolled + 1000,
            "EnvelopeMeta extension must survive replay"
        );
        assert!(b_env.expires_at <= rolled + max_env);
    }

    #[test]
    fn recovers_from_corrupt_backup_when_primary_is_missing() {
        let path = tmp_path("backup-only");
        let master = [12u8; 32];
        let mbox = b"mbox-bk".to_vec();
        let now = 11_000_000;
        {
            let mut node = open_node(&path, now).unwrap();
            node.register(&mbox, caps(&master, &mbox), None, now).unwrap();
            node.deposit(&mbox, b"keep".to_vec(), now, now + 3600).unwrap();
        }
        // 本体が消え、退避だけが残った状態(書き直し途中のクラッシュ等)。
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let backup = path.with_file_name(format!("{name}.corrupt-123456789"));
        std::fs::rename(&path, &backup).unwrap();
        assert!(!path.exists());
        let mut node = open_node(&path, now + 1).unwrap();
        assert!(path.exists());
        assert_eq!(fetch_count(&mut node, &master, &mbox, now + 1), 1);
    }

    #[test]
    fn duplicate_deposit_journals_only_metadata() {
        let path = tmp_path("dup");
        let master = [4u8; 32];
        let mbox = b"mbox-d".to_vec();
        let now = 7_000_000;
        let big = vec![0x42u8; 512 * 1024];
        {
            let mut node = open_node(&path, now).unwrap();
            node.register(&mbox, caps(&master, &mbox), None, now).unwrap();
            node.deposit(&mbox, big.clone(), now, now + 60).unwrap();
            let after_first = std::fs::metadata(&path).unwrap().len();
            for i in 0..20 {
                node.deposit(&mbox, big.clone(), now, now + 120 + i).unwrap();
            }
            node.put_object(4, &[2u8; 56], 1, vec![1u8; 100_000], now + 60, now, true).unwrap();
            let before_reput = std::fs::metadata(&path).unwrap().len();
            node.put_object(4, &[2u8; 56], 1, vec![1u8; 100_000], now + 999, now, true).unwrap();
            let after = std::fs::metadata(&path).unwrap().len();
            // 同一内容の再送は本体を書かない(数百バイト程度の増加に収まる)。
            assert!(before_reput - after_first < 100_000 + 20 * 512, "dup deposits grew journal");
            assert!(after - before_reput < 512, "identical re-put grew journal");
        }
        // 延長後の期限が再生される(短い方の期限を過ぎても残る)。
        let mut node = open_node(&path, now + 100).unwrap();
        assert_eq!(fetch_count(&mut node, &master, &mbox, now + 100), 1);
        assert!(node.objects.get(4, &[2u8; 56], now + 500).is_some());
    }

    #[test]
    fn expired_junk_records_do_not_push_out_live_ones_on_replay() {
        // 無認証の預け入れで、短命のごみを上限まで詰めては期限切れにする、を繰り返す。
        // 実行時は預け入れ時に期限切れを捨てるので上限内に収まる。再生でも同じく
        // 記録時点で捨てるので、後から預けられた本物が押し出されない。
        let path = tmp_path("junk");
        let master = [2u8; 32];
        let mbox = b"mbox-j".to_vec();
        let t0 = 8_000_000;
        {
            let mut node = open_node(&path, t0).unwrap();
            node.register(&mbox, caps(&master, &mbox), None, t0).unwrap();
            for round in 0..3u64 {
                let t = t0 + round * 10;
                for i in 0..crate::node::MAX_ENVELOPES_PER_MAILBOX as u64 {
                    let blob = [round.to_be_bytes(), i.to_be_bytes()].concat();
                    node.deposit(&mbox, blob, t, t + 1).unwrap();
                }
            }
            node.deposit(&mbox, b"real".to_vec(), t0 + 40, t0 + 3600).unwrap();
        }
        let mut node = open_node(&path, t0 + 50).unwrap();
        assert_eq!(fetch_count(&mut node, &master, &mbox, t0 + 50), 1);
    }

    #[test]
    fn registration_hands_out_a_sync_ticket_that_completes() {
        let path = tmp_path("ticket");
        let master = [1u8; 32];
        let mbox = b"mbox-t".to_vec();
        let mut node = open_node(&path, 9_000_000).unwrap();
        node.register(&mbox, caps(&master, &mbox), None, 9_000_000).unwrap();
        let ticket = node.take_sync_ticket().expect("registration must wait for sync");
        // ロックを手放した後に待つ想定。同期スレッドが周期的に同期する。
        assert!(ticket.wait(std::time::Duration::from_secs(5)));
        // 登録以外(預け入れ)では札を出さない(グループコミットに任せる)。
        node.deposit(&mbox, b"x".to_vec(), 9_000_000, 9_003_600).unwrap();
        assert!(node.take_sync_ticket().is_none());
    }

    #[test]
    fn denied_objects_are_quarantined_and_restore_after_restart() {
        let path = tmp_path("deny");
        let now = 10_000_000;
        let acct = [3u8; 32];
        let mut post = acct.to_vec();
        post.extend_from_slice(&[1u8; 24]);
        {
            let mut node = open_node(&path, now).unwrap();
            node.put_object(4, &post, 1, b"bad".to_vec(), now + 3600, now, true).unwrap();
            node.put_object(4, &[9u8; 56], 1, b"ok".to_vec(), now + 3600, now, true).unwrap();
            let _restored = node.set_denied_prefixes(vec![acct.to_vec()], now);
            // 配信には出ないが、TTL 内では消えない。
            assert!(node.objects.get(4, &post, now).is_none());
            assert!(node.objects.len() == 2);
        }
        // 再起動で隔離状態が再生される。
        let mut node = open_node(&path, now + 1).unwrap();
        assert!(node.objects.get(4, &post, now + 1).is_none());
        assert!(node.objects.get(4, &[9u8; 56], now + 1).is_some());
        assert!(node.objects.len() == 2);
        // 実行時の拒否リストに無ければ、期限内のオブジェクトは配信へ戻る。
        let _restored = node.set_denied_prefixes(Vec::new(), now + 1);
        assert_eq!(node.objects.get(4, &post, now + 1).unwrap().1, b"bad".to_vec());
        drop(node);
        // 解除もジャーナルに残り、再起動後も配信へ戻ったまま。
        let mut node = open_node(&path, now + 2).unwrap();
        assert_eq!(node.objects.get(4, &post, now + 2).unwrap().1, b"bad".to_vec());
    }

    #[test]
    fn foreign_file_is_never_overwritten() {
        let path = tmp_path("foreign");
        std::fs::write(&path, b"my important notes").unwrap();
        assert!(open_node(&path, 1).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"my important notes");
    }

    #[test]
    fn group_commit_flushes_on_drop() {
        let path = tmp_path("sync");
        let master = [8u8; 32];
        let mbox = b"mbox-s".to_vec();
        let now = 6_000_000;
        {
            let mut node = open_node(&path, now).unwrap();
            node.register(&mbox, caps(&master, &mbox), None, now).unwrap();
            for i in 0..50u8 {
                node.deposit(&mbox, vec![i; 10], now, now + 3600).unwrap();
            }
        }
        let mut node = open_node(&path, now + 1).unwrap();
        assert_eq!(fetch_count(&mut node, &master, &mbox, now + 1), 50);
    }

    #[test]
    fn runtime_compaction_keeps_state() {
        let path = tmp_path("compact");
        let master = [6u8; 32];
        let mbox = b"mbox-k".to_vec();
        let now = 5_000_000;
        let mut node = open_node(&path, now).unwrap();
        node.register(&mbox, caps(&master, &mbox), None, now).unwrap();
        node.deposit(&mbox, b"stay".to_vec(), now, now + 3600).unwrap();
        // 圧縮を直接起こす(しきい値に達するまで書くのは重いので)。
        node.force_compact_for_test().unwrap();
        node.deposit(&mbox, b"after".to_vec(), now, now + 3600).unwrap();
        drop(node);
        let mut node = open_node(&path, now + 1).unwrap();
        assert_eq!(fetch_count(&mut node, &master, &mbox, now + 1), 2);
    }
}
