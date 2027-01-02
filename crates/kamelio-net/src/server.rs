//! メールボックスノードサーバー。TCP でリクエストを処理する。
//!
//! スレッドモデル: 接続ごとに 1 スレッド。ノード状態は共有ミューテックスで
//! 保護する。小規模ノードには十分で、非同期ランタイムへの依存を避けられる。
//!
//! ## 資源枯渇対策(接続は無認証で張れるため)
//!
//! - 同時接続数を `MAX_CONNECTIONS` で制限する(超過分は即切断)
//! - フレーム本体は宣言長を一括確保せず、受信に応じて伸ばす
//!   (ヘッダーだけ送って放置する接続で 2 MiB ずつ確保させられない)
//! - 1 フレームの受信に総時間の上限を設ける(1 バイトずつの低速送信対策)
//! - 接続の寿命に上限を設ける(スロットの恒久占有対策)

use crate::protocol::{RemoveOp, Request, Response, MAX_FRAME_LEN};
use kamelio_delivery::{Caps, MailboxNode};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use web_time::Instant;

pub use crate::http::HttpOptions;

/// 同時接続数の上限。
pub const MAX_CONNECTIONS: usize = 256;
/// 読み書き 1 回あたりのタイムアウト(アイドル接続の切断)。
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// 登録の応答前に、ジャーナルの同期を待つ上限。
const SYNC_WAIT: Duration = Duration::from_secs(5);
/// 1 フレームの受信に許す総時間。
pub(crate) const FRAME_DEADLINE: Duration = Duration::from_secs(60);
/// 1 接続の最大寿命。
const MAX_CONN_LIFETIME: Duration = Duration::from_secs(600);
/// フレーム受信時の読み込み単位。
const READ_CHUNK: usize = 16 * 1024;

/// `ListObjects` 系の 1 ページ分のキー一覧。
type ObjectKeyPage = Vec<(Vec<u8>, u64)>;

// テスト用: 実際にハイブリッド署名検証を呼んだ回数(スレッドローカル)。
#[cfg(test)]
thread_local! {
    static VERIFY_CALLS: std::cell::Cell<[usize; 4]> = const { std::cell::Cell::new([0; 4]) };
}
#[cfg(test)]
const VERIFY_PROFILE_EXT: usize = 0;
#[cfg(test)]
const VERIFY_POST: usize = 1;
#[cfg(test)]
const VERIFY_DEVICES: usize = 2;
#[cfg(test)]
const VERIFY_BACKLOG_POST: usize = 3;
#[cfg(test)]
fn bump_verify(which: usize) {
    VERIFY_CALLS.with(|c| {
        let mut a = c.get();
        a[which] += 1;
        c.set(a);
    });
}
#[cfg(test)]
fn verify_calls() -> [usize; 4] {
    VERIFY_CALLS.with(|c| c.get())
}
#[cfg(test)]
fn reset_verify_calls() {
    VERIFY_CALLS.with(|c| c.set([0; 4]));
}

fn verification_context(
    root_hash: &[u8; 32],
    devices_hash: &[u8; 32],
    payload_expires_at: u64,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(72);
    buf.extend_from_slice(root_hash);
    buf.extend_from_slice(devices_hash);
    buf.extend_from_slice(&payload_expires_at.to_be_bytes());
    kamelio_crypto::hash::sha256(&buf)
}

/// 送信元ごとの同時接続数の上限(1 送信元による全枠の占有対策)。
/// ループバック(手元の検証や HTTP 中継経由の接続)は
/// 送信元を区別できないため対象外。
pub const MAX_CONNECTIONS_PER_SOURCE: usize = 16;

type SourceCounts = Arc<Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>;

/// 送信元ごとの接続数を接続終了時に戻すガード。
struct SourceGuard {
    counts: SourceCounts,
    ip: std::net::IpAddr,
}

impl SourceGuard {
    fn try_acquire(counts: &SourceCounts, ip: std::net::IpAddr) -> Option<SourceGuard> {
        let mut map = counts.lock().ok()?;
        let c = map.entry(ip).or_insert(0);
        if *c >= MAX_CONNECTIONS_PER_SOURCE {
            return None;
        }
        *c += 1;
        Some(SourceGuard {
            counts: Arc::clone(counts),
            ip,
        })
    }
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.counts.lock() {
            if let Some(c) = map.get_mut(&self.ip) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    map.remove(&self.ip);
                }
            }
        }
    }
}

/// 同時接続数のカウンタを接続終了時に必ず戻すためのガード。
struct ConnGuard(Arc<AtomicUsize>);

impl ConnGuard {
    /// 上限未満なら枠を確保する。
    fn try_acquire(active: &Arc<AtomicUsize>) -> Option<ConnGuard> {
        let prev = active.fetch_add(1, Ordering::SeqCst);
        if prev >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(ConnGuard(Arc::clone(active)))
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// ルート鍵オブジェクトの自己証明検査: オブジェクトはハイブリッド検証鍵として
/// 復号できる固定長(1984 バイト)で、キー(32 バイト)はその key_id(SHA-256)と
/// 一致すること。ML-DSA 部は任意のバイト列でも復号できるため、約 2 KB の任意データを
/// 自分のハッシュの下に置くことは防げない(他の無認証 put と同等で、件数・総量の
/// 上限と期限で有界)。ここで防ぐのは他人の枠の占有と、大きなデータの保管である。
fn root_key_object_valid(key: &[u8], object: &[u8]) -> bool {
    key.len() == 32
        && kamelio_core::hybrid::HybridVerifyingKey::from_bytes(object).is_ok()
        && kamelio_core::hybrid::key_id_of_bytes(object)[..] == key[..]
}

/// 添付断片の内容アドレス検査: キーは内容の SHA-256 であること。
fn attachment_object_valid(key: &[u8], object: &[u8]) -> bool {
    key.len() == 32 && kamelio_crypto::hash::sha256(object)[..] == key[..]
}

/// ModFlag の内容アドレス検査: キー後半 32 バイトは内容の SHA-256 であること。
/// 前半のアカウント帰属は署名検証を行うクライアント側で閉じる。
fn mod_flag_object_valid(key: &[u8], object: &[u8]) -> bool {
    // 仕様上のフラグ本文は 8 KiB まで。ノードが大きな不変オブジェクトを
    // 保管すると、取得側が仕様どおり捨てる一方で一覧と容量だけを占有できる。
    key.len() == 64
        && !object.is_empty()
        && object.len() <= 8 * 1024
        && key.get(32..) == Some(&kamelio_crypto::hash::sha256(object)[..])
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 配信拒否の解除で配信へ戻った投稿を、メモリ上の索引へ戻す。
///
/// 候補と検証用材料の収集だけをノードのロック内で行い、重い署名検証はロックの外で
/// 行う。投入前には `recent_insert` / `reaction_apply` が保管バイトと拒否状態を
/// 再検査する。1 回に確かめる件数は `RESTORED_REINDEX_CAP` まで。残りは次の
/// 再公開・再起動時の再構築で取り込まれる。
pub fn reindex_restored_posts(node: &Arc<Mutex<MailboxNode>>, keys: &[Vec<u8>]) {
    use kamelio_delivery::recent;
    let t = now();
    let groups = match node.lock() {
        Ok(mut n) => n.restored_backlog(keys, t),
        Err(_) => return,
    };
    for group in groups {
        let Some(devices) = recent::verify_devices(&group.root, &group.devices, t) else {
            continue;
        };
        let mut listed = Vec::new();
        let mut reacted = Vec::new();
        for post in &group.posts {
            let Some(obj) = recent::verify_post_with(&post.key, &post.object, &devices, t) else {
                continue;
            };
            if let Some((author, created_at)) = post.listed {
                listed.push((&post.key, &post.object, author, created_at));
            }
            if post.reacts {
                reacted.push((&post.key, &post.object, obj));
            }
        }
        let Ok(mut n) = node.lock() else {
            return;
        };
        for (key, object, author, created_at) in listed {
            n.recent_insert(
                key,
                object,
                author,
                created_at,
                t,
                &group.root,
                &group.devices,
            );
        }
        for (key, object, obj) in reacted {
            n.reaction_apply(key, object, &obj.payload, t, &group.root, &group.devices);
        }
    }
}

/// メールボックスノードのサーバー。
pub struct NodeServer {
    node: Arc<Mutex<MailboxNode>>,
    /// 同じポートで受ける HTTP(ブラウザ版)の設定。
    http: Arc<HttpOptions>,
}

impl NodeServer {
    pub fn new(mut node: MailboxNode) -> Self {
        // 「みんなの投稿」の索引はメモリ上だけなので、保管中の投稿から作り直す。
        node.rebuild_recent(now());
        node.rebuild_reactions(now());
        NodeServer {
            node: Arc::new(Mutex::new(node)),
            http: Arc::new(HttpOptions::default()),
        }
    }

    /// HTTP の受け口(静的ファイル・中継)の設定を変える。`/rpc` は設定によらず受ける。
    pub fn with_http_options(mut self, opts: HttpOptions) -> Self {
        self.http = Arc::new(opts);
        self
    }

    /// 内部ノードへの参照(テスト・登録用)。
    /// 任意の Read+Write ストリーム上で 1 接続を処理する(旧 Tor オニオン
    /// サービス等の TCP 以外のトランスポート用)。ブロッキングなので
    /// 呼び出し側のスレッドで駆動すること。`set_timeout` はトランスポート
    /// 固有のタイムアウト設定(内部で op タイムアウトを持つストリームは
    /// no-op でよい)。
    pub fn handle_stream<S: Read + Write + IoTimeout>(&self, stream: S) -> std::io::Result<()> {
        handle_conn(stream, Arc::clone(&self.node), Arc::clone(&self.http))
    }

    pub fn node(&self) -> Arc<Mutex<MailboxNode>> {
        Arc::clone(&self.node)
    }

    /// リッスンしてリクエストを処理し続ける。戻らない。
    pub fn serve(&self, addr: &str) -> std::io::Result<()> {
        let listener = TcpListener::bind(addr)?;
        let active = Arc::new(AtomicUsize::new(0));
        let sources: SourceCounts = Arc::new(Mutex::new(std::collections::HashMap::new()));
        for stream in listener.incoming() {
            let s = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            // 送信元ごとの上限(ループバックは対象外。IPv4-mapped IPv6 を正規化し、
            // IPv6 は /64 プレフィックス単位で計上して単一ホストの多数アドレス取得を防ぐ)。
            let source_guard = match s.peer_addr() {
                Ok(a) => {
                    let ip = a.ip().to_canonical();
                    if !ip.is_loopback() {
                        let key_ip = match ip {
                            std::net::IpAddr::V4(_) => ip,
                            std::net::IpAddr::V6(v6) => {
                                let segs = v6.segments();
                                std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                                    segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0,
                                ))
                            }
                        };
                        match SourceGuard::try_acquire(&sources, key_ip) {
                            Some(g) => Some(g),
                            None => {
                                drop(s);
                                continue;
                            }
                        }
                    } else {
                        None
                    }
                }
                Err(_) => {
                    drop(s);
                    continue;
                }
            };
            // 上限超過の接続は即座に閉じる(スレッドもバッファも作らない)。
            let Some(guard) = ConnGuard::try_acquire(&active) else {
                drop(s);
                continue;
            };
            let node = Arc::clone(&self.node);
            let http = Arc::clone(&self.http);
            // スレッド生成に失敗した場合はクロージャごとガードが破棄され、
            // カウンタは戻る(パニックしない Builder を使う)。
            let _ = std::thread::Builder::new().spawn(move || {
                let _guard = guard;
                let _source_guard = source_guard;
                let _ = handle_conn(s, node, http);
            });
        }
        Ok(())
    }

    /// リクエスト 1 件を処理する(トランスポート非依存)。
    pub fn handle(node: &Arc<Mutex<MailboxNode>>, req: &Request) -> Response {
        // 検証許可証の枯渇で索引へ入れられなかった投稿を、次のリクエスト処理で
        // 先に再試行する(ロックの外で署名検証し、まだ枯渇していれば再び待ち行列へ)。
        Self::retry_deferred_posts(node);
        // 取り込み直しの再試行待ち(身元より先に届いた投稿・反応など)も、新しい
        // ROOT_KEY/DEVICE_LIST の put を待たずに後続のリクエストで進める。
        Self::retry_pending_backlog(node);
        // プロフィールの拡張は、このノードに保管中のルート鍵で署名を確かめてから受け付ける
        // (署名の検証は重いのでロックの外で)。
        if let Request::PutObject {
            kind: crate::protocol::objkind::PROFILE_EXT,
            key,
            version,
            object,
            ..
        } = req
        {
            if !Self::profile_ext_valid(node, key, *version, object) {
                return Response::Error("InvalidObject".into());
            }
        }
        let (resp, ticket) = {
            let mut guard = match node.lock() {
                Ok(n) => n,
                Err(_) => return Response::Error("internal".into()),
            };
            let resp = Self::handle_locked(&mut guard, req);
            (resp, guard.take_sync_ticket())
        };
        // 永続化つきノードでの登録は、ディスクへの同期を確かめてから応答する
        // (ロックを手放してから待つので、他のリクエストは止めない)。同期を確認
        // できなければ成功とは答えない(クライアントは後で登録し直す)。
        if let Some(t) = ticket {
            if !t.wait(SYNC_WAIT) {
                return Response::Error(format!(
                    "{:?}",
                    kamelio_delivery::DeliveryError::PersistFailed
                ));
            }
        }
        // 掲載を希望する投稿は「みんなの投稿」に載せる。署名の検証(重い)はロックの外で行う。
        if let (
            Response::Ok,
            Request::PutObject {
                kind: crate::protocol::objkind::POST,
                key,
                object,
                ..
            },
        ) = (&resp, req)
        {
            let need_retry = Self::index_post(node, key, object);
            if need_retry {
                if let Ok(mut n) = node.lock() {
                    n.defer_post_reindex(key, object);
                }
            }
            // 身元より先に届いていた反応の取り込みが途中なら、著者の投稿が届くたびに続ける。
            if let Some(author) = key.get(..32) {
                if node.lock().is_ok_and(|n| n.backlog_more(author)) {
                    Self::index_listed_backlog(node, author);
                }
            }
        }
        // 身元(ルート鍵・端末リスト)が投稿より後に届いたときは、その著者の投稿を取り込み直す。
        if let (
            Response::Ok,
            Request::PutObject {
                kind: crate::protocol::objkind::DEVICE_LIST | crate::protocol::objkind::ROOT_KEY,
                key,
                ..
            },
        ) = (&resp, req)
        {
            Self::index_listed_backlog(node, key);
        }
        resp
    }

    /// プロフィールの拡張の put を確かめる: 中身がそのアカウント(キー)のもので、署名した版が
    /// put の版と同じで、このノードに保管中のルート鍵で署名が通ること。put は無認証なので、
    /// 確かめないと第三者がごみを最大の版で置き、著者のヘッダー・固定投稿の更新を期限
    /// (最長 90 日)まで版の巻き戻しとして拒否させられる。版を束縛するのは、著者が以前に署名した
    /// 拡張を大きな版で置き直させないため。ルート鍵をまだ預かっていなければ受け付けない
    /// (アプリは身元を公開してから拡張を出す)。
    fn profile_ext_valid(
        node: &Arc<Mutex<MailboxNode>>,
        key: &[u8],
        version: u64,
        object: &[u8],
    ) -> bool {
        use kamelio_core::objects::{ProfileExt, SignedObject};
        if key.len() != 32 || object.is_empty() {
            return false;
        }
        let Ok(signed) = SignedObject::<ProfileExt>::decode_envelope(object) else {
            return false;
        };
        if signed.payload.account[..] != key[..] || signed.payload.version != version {
            return false;
        }
        let t = now();
        let object_hash = kamelio_crypto::hash::sha256(object);
        let root = match node.lock() {
            Ok(mut n) => n
                .objects
                .get(crate::protocol::objkind::ROOT_KEY, key, t)
                .map(|(_, o)| o),
            Err(_) => return false,
        };
        let Some(root) = root else { return false };
        let root_hash = kamelio_crypto::hash::sha256(&root);
        // 同じ (key, オブジェクト内容)・同じルート鍵の検証結果は使い回す。
        // 失敗した署名・既に受理済みの署名を投げ直すだけで ML-DSA 検証を
        // 繰り返させない(有効な新しい版は別の object_hash なので通常どおり検証)。
        let cached = match node.lock() {
            Ok(n) => n.verification_cache_get(
                kamelio_delivery::node::VERIFY_DOMAIN_PROFILE_EXT,
                key,
                &object_hash,
                &root_hash,
                t,
                u64::MAX,
            ),
            Err(_) => return false,
        };
        if let Some(ok) = cached {
            return ok;
        }
        let permitted = match node.lock() {
            Ok(mut n) => n.take_verification_permit_for(key, t),
            Err(_) => return false,
        };
        if !permitted {
            return false;
        }
        let Ok(vk) = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&root) else {
            return false;
        };
        #[cfg(test)]
        bump_verify(VERIFY_PROFILE_EXT);
        let ok = signed.verify(&vk).is_ok();
        if let Ok(mut n) = node.lock() {
            n.verification_cache_put(
                kamelio_delivery::node::VERIFY_DOMAIN_PROFILE_EXT,
                key,
                &object_hash,
                &root_hash,
                ok,
                t,
                u64::MAX,
            );
        }
        ok
    }

    /// 検証許可証の枯渇などで残った取り込み直しの再試行を進める。
    /// 1 リクエストで扱う著者の数は区切り、処理できなかった分は待ち行列へ戻る。
    fn retry_pending_backlog(node: &Arc<Mutex<MailboxNode>>) {
        const RETRY_AUTHORS: usize = 4;
        let authors = match node.lock() {
            Ok(mut n) => n.take_backlog_retries(RETRY_AUTHORS),
            Err(_) => return,
        };
        for author in authors {
            Self::index_listed_backlog(node, &author);
        }
    }

    fn index_listed_backlog(node: &Arc<Mutex<MailboxNode>>, author: &[u8]) {
        // 1 回の put で取り込む反応の投稿は `BACKLOG_PAGES` ページ(1 ページ 16 件)まで。残りは
        // その著者の次の put で続ける(無認証の put 1 回で重い検証を際限なく行わない)。
        const BACKLOG_PAGES: usize = 4;
        for _ in 0..BACKLOG_PAGES {
            if !Self::index_listed_backlog_page(node, author) {
                break;
            }
        }
    }

    /// 取り込み直しを 1 ページ行う。続きがあれば true。
    fn index_listed_backlog_page(node: &Arc<Mutex<MailboxNode>>, author: &[u8]) -> bool {
        use kamelio_delivery::recent;
        let t = now();
        let backlog = match node.lock() {
            Ok(mut n) => n.listed_backlog_for_server(author, t),
            Err(_) => return false,
        };
        let Some(b) = backlog else { return false };
        let more = b.more;
        // 署名の検証(重い)はロックの外で。端末リストは 1 回だけ確かめて使い回す。
        let root_hash = kamelio_crypto::hash::sha256(&b.root);
        let devices_hash = kamelio_crypto::hash::sha256(&b.devices);
        let devices = match node
            .lock()
            .ok()
            .and_then(|n| n.verified_devices_get(&root_hash, &devices_hash, t))
        {
            Some(d) => Some(d),
            None => {
                let permitted = node
                    .lock()
                    .ok()
                    .is_some_and(|mut n| n.take_verification_permit_for(author, t));
                if !permitted {
                    // 許可証が取れなかった: タイムスタンプは進めず、次の機会に再試行する。
                    if let Ok(mut n) = node.lock() {
                        n.backlog_mark_more(author);
                    }
                    return false;
                }
                #[cfg(test)]
                bump_verify(VERIFY_DEVICES);
                recent::verify_devices(&b.root, &b.devices, t).inspect(|d| {
                    if let Ok(mut n) = node.lock() {
                        n.verified_devices_put(root_hash, devices_hash, t, (*d).clone());
                    }
                })
            }
        };
        let Some(devices) = devices else {
            // 端末リストが確かめられない: この中身では候補をどれも確かめられないので、同じ
            // 端末リストでは繰り返さない(続きを取り込もうとして毎回確かめ直さない)。
            if let Ok(mut n) = node.lock() {
                let keys = b
                    .listed
                    .iter()
                    .chain(b.reactions.iter())
                    .map(|(k, _)| k.clone())
                    .collect();
                n.backlog_rejected(author, b.fingerprint, keys);
                n.backlog_commit(author, &b, false);
            }
            return false;
        };
        let mut rejected: Vec<Vec<u8>> = Vec::new();
        let mut verified = Vec::new();
        let mut out_of_budget = false;
        for (k, p) in &b.listed {
            let permitted = node
                .lock()
                .ok()
                .is_some_and(|mut n| n.take_verification_permit_for(author, t));
            if !permitted {
                out_of_budget = true;
                break;
            }
            #[cfg(test)]
            bump_verify(VERIFY_BACKLOG_POST);
            match recent::verify_listed_with(k, p, &devices, t) {
                Some((a, at)) => verified.push((k, p, a, at)),
                None => rejected.push(k.clone()),
            }
        }
        // 身元より先に届いていた反応も数に入れる(古い順)。
        let mut reacted = Vec::new();
        if !out_of_budget {
            for (k, p) in &b.reactions {
                let permitted = node
                    .lock()
                    .ok()
                    .is_some_and(|mut n| n.take_verification_permit_for(author, t));
                if !permitted {
                    out_of_budget = true;
                    break;
                }
                #[cfg(test)]
                bump_verify(VERIFY_BACKLOG_POST);
                match recent::verify_post_with(k, p, &devices, t) {
                    Some(o) => reacted.push((k, p, o)),
                    None => rejected.push(k.clone()),
                }
            }
        }
        let Ok(mut n) = node.lock() else { return false };
        // 確かめられなかった投稿は、同じ端末リストでは確かめ直さない。
        n.backlog_rejected(author, b.fingerprint, rejected);
        for (k, p, a, at) in verified {
            n.recent_insert(k, p, a, at, t, &b.root, &b.devices);
        }
        for (k, p, o) in reacted {
            n.reaction_apply(k, p, &o.payload, t, &b.root, &b.devices);
        }
        if out_of_budget {
            // 残りは次のリクエストで取り込む。取り込み時刻は進めない。
            n.backlog_mark_more(author);
            return false;
        }
        n.backlog_commit(author, &b, more);
        more
    }

    /// put された投稿を索引に入れる: 掲載を希望する投稿は「みんなの投稿」に、反応(いいね・
    /// リポスト・返信・削除)を含む投稿は反応の数に。署名の検証(重い)はロックの外で、
    /// 両方に入る投稿(掲載つきの返信・引用など)でも端末リストと投稿の署名は 1 回だけ確かめる。
    /// 枯渇で保留した投稿を、次のリクエスト処理時に少しずつ再試行する。
    fn retry_deferred_posts(node: &Arc<Mutex<MailboxNode>>) {
        const RETRY_BATCH: usize = 4;
        let entries = match node.lock() {
            Ok(mut n) => n.take_deferred_post_reindex(RETRY_BATCH),
            Err(_) => return,
        };
        for (key, object) in entries {
            if Self::index_post(node, &key, &object) {
                if let Ok(mut n) = node.lock() {
                    n.defer_post_reindex(&key, &object);
                }
            }
        }
    }

    /// put された投稿を索引に入れる: 掲載を希望する投稿は「みんなの投稿」に、反応(いいね・
    /// リポスト・返信・削除)を含む投稿は反応の数に。署名の検証(重い)はロックの外で、
    /// 両方に入る投稿(掲載つきの返信・引用など)でも端末リストと投稿の署名は 1 回だけ確かめる。
    /// 検証許可証が枯渇して処理できなかった場合は true を返す(呼び出し側で再試行待ちにする)。
    fn index_post(node: &Arc<Mutex<MailboxNode>>, key: &[u8], object: &[u8]) -> bool {
        use kamelio_core::objects::{PublicPost, SignedObject};
        use kamelio_delivery::{reactions, recent};
        let listed = recent::listed_candidate(key, object);
        let reacts = SignedObject::<PublicPost>::decode_envelope(object)
            .map(|o| reactions::has_reactions(&o.payload))
            .unwrap_or(false);
        if listed.is_none() && !reacts {
            return false;
        }
        let t = now();
        let object_hash = kamelio_crypto::hash::sha256(object);
        let (need_listed, need_react, inputs) = match node.lock() {
            Ok(n) => {
                // 載っている投稿・取り込み済みの反応の再 put(期限延長)では検証し直さない
                // (無認証で重い検証を繰り返させない)。
                let need_listed = listed.is_some_and(|(_, at)| !n.recent_contains(key, at));
                let need_react = reacts && !n.reaction_seen(key);
                if !need_listed && !need_react {
                    return false;
                }
                (
                    need_listed,
                    need_react,
                    n.listed_verification_inputs(key, t),
                )
            }
            Err(_) => return false,
        };
        let Some((root_bytes, devices_bytes)) = inputs else {
            return false;
        };
        // 端末リストの署名ペイロード期限。期限切れ(または読めない)リストで検証済みの
        // キャッシュをヒットさせない(キャッシュ TTL より先に失効させる)。
        let Some(payload_expires_at) = recent::device_list_payload_expiry(&devices_bytes) else {
            return false;
        };
        if t >= payload_expires_at {
            return false;
        }
        let root_hash = kamelio_crypto::hash::sha256(&root_bytes);
        let devices_hash = kamelio_crypto::hash::sha256(&devices_bytes);
        let context_hash =
            verification_context(&root_hash, &devices_hash, payload_expires_at);
        let cached = match node.lock() {
            Ok(n) => n.verification_cache_get(
                kamelio_delivery::node::VERIFY_DOMAIN_POST,
                key,
                &object_hash,
                &context_hash,
                t,
                payload_expires_at,
            ),
            Err(_) => return false,
        };
        if cached == Some(false) {
            return false;
        }
        let verified_obj = if cached == Some(true) {
            // 以前に同じ (キー, 内容, 端末リスト) で署名検証済み(端末リストは期限内)。
            // 重い検証は省き、ペイロードだけ安価にデコードして索引へ入れる。
            SignedObject::<PublicPost>::decode_envelope(object).ok()
        } else {
            // 端末リストの検証(ルート鍵のハイブリッド署名)もハッシュでキャッシュする。
            let devices = match node
                .lock()
                .ok()
                .and_then(|n| n.verified_devices_get(&root_hash, &devices_hash, t))
            {
                Some(d) => d,
                None => {
                    let permitted = node
                        .lock()
                        .ok()
                        .is_some_and(|mut n| n.take_verification_permit_for(key, t));
                    if !permitted {
                        return true;
                    }
                    #[cfg(test)]
                    bump_verify(VERIFY_DEVICES);
                    let Some(d) = recent::verify_devices(&root_bytes, &devices_bytes, t) else {
                        if let Ok(mut n) = node.lock() {
                            n.verification_cache_put(
                                kamelio_delivery::node::VERIFY_DOMAIN_POST,
                                key,
                                &object_hash,
                                &context_hash,
                                false,
                                t,
                                payload_expires_at,
                            );
                        }
                        return false;
                    };
                    if let Ok(mut n) = node.lock() {
                        n.verified_devices_put(root_hash, devices_hash, t, d.clone());
                    }
                    d
                }
            };
            let permitted = node
                .lock()
                .ok()
                .is_some_and(|mut n| n.take_verification_permit_for(key, t));
            if !permitted {
                return true;
            }
            #[cfg(test)]
            bump_verify(VERIFY_POST);
            let verified = recent::verify_post_with(key, object, &devices, t);
            let ok = verified.is_some();
            // 負の結果(署名不正・端末リストに無い端末など)も文脈つきでキャッシュし、
            // 同じ不正オブジェクトの再送で検証を繰り返さない。端末リストが変われば
            // 文脈ハッシュが変わるので、正規の更新・新端末は改めて検証される。
            if let Ok(mut n) = node.lock() {
                n.verification_cache_put(
                    kamelio_delivery::node::VERIFY_DOMAIN_POST,
                    key,
                    &object_hash,
                    &context_hash,
                    ok,
                    t,
                    payload_expires_at,
                );
            }
            verified
        };
        let Some(obj) = verified_obj else {
            return false;
        };
        if let Ok(mut n) = node.lock() {
            if need_listed {
                if let Some((author, created_at)) = listed {
                    n.recent_insert(
                        key,
                        object,
                        author,
                        created_at,
                        t,
                        &root_bytes,
                        &devices_bytes,
                    );
                }
            }
            if need_react {
                n.reaction_apply(key, object, &obj.payload, t, &root_bytes, &devices_bytes);
            }
        }
        false
    }

    fn handle_locked(node: &mut MailboxNode, req: &Request) -> Response {
        let t = now();
        match req {
            Request::Challenge => {
                let (ch, exp) = node.issue_challenge(t);
                Response::Challenge {
                    challenge: ch,
                    expiry: exp,
                }
            }
            Request::Register {
                mailbox_id,
                read,
                ack,
                delete,
                overwrite_proof,
                pow,
            } => {
                let proof_ref = overwrite_proof.as_ref().map(|(ch, exp, pr)| (ch, *exp, pr));
                let pow_ref = pow.as_ref().map(|(ch, exp, nonce)| (ch, *exp, *nonce));
                match node.register_with_pow(
                    mailbox_id,
                    Caps {
                        read: *read,
                        ack: *ack,
                        delete: *delete,
                    },
                    proof_ref,
                    pow_ref,
                    t,
                ) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(format!("{e:?}")),
                }
            }
            Request::Deposit {
                mailbox_id,
                blob,
                expires_at,
            } => match node.deposit(mailbox_id, blob.clone(), t, *expires_at) {
                Ok(id) => Response::Deposited { id },
                Err(e) => Response::Error(format!("{e:?}")),
            },
            Request::Fetch {
                mailbox_id,
                challenge,
                expiry,
                proof,
            } => match node.fetch(mailbox_id, challenge, *expiry, proof, t) {
                Ok(envs) => Response::Envelopes {
                    envs: envs.into_iter().map(|e| (e.id.to_vec(), e.blob)).collect(),
                },
                Err(e) => Response::Error(format!("{e:?}")),
            },
            Request::Remove {
                op,
                mailbox_id,
                ids,
                challenge,
                expiry,
                proof,
            } => {
                let result = match op {
                    RemoveOp::Ack => node.ack(mailbox_id, ids, challenge, *expiry, proof, t),
                    RemoveOp::Delete => node.delete(mailbox_id, ids, challenge, *expiry, proof, t),
                };
                match result {
                    Ok(count) => Response::Removed {
                        count: count as u64,
                    },
                    Err(e) => Response::Error(format!("{e:?}")),
                }
            }
            // 未知の種別・キーの形・空の中身を拒否する(一覧を乱すだけのごみや、
            // 0 バイト/極小オブジェクトを大量に置いて容量を占有させない)。
            // 既知種別のキー長: アカウント系 32、バンドル 48、投稿 56、ModFlag 64。
            Request::PutObject {
                kind, key, object, ..
            } if !kamelio_delivery::objects::is_known_kind(*kind)
                || !kamelio_delivery::objects::valid_key_shape(*kind, key)
                || object.is_empty() =>
            {
                Response::Error("InvalidObject".into())
            }
            // ModFlag の版は 1 固定(大きな版番号を先に置いて正当な再公開を実質無効化させない)。
            Request::PutObject {
                kind,
                version,
                ..
            } if *kind == crate::protocol::objkind::MOD_FLAG && *version != 1 =>
            {
                Response::Error("InvalidObject".into())
            }
            Request::PutObject {
                kind,
                key,
                version,
                object,
                expires_at,
            } if *kind == crate::protocol::objkind::MOD_FLAG
                && !mod_flag_object_valid(key, object) =>
            {
                // 内容アドレスに合わないものは保管しない。検査しないと無認証 put で
                // 正規のフラグキーを先に占有し、 immutable な版 1 のまま締め出せる。
                let _ = (version, expires_at);
                Response::Error("InvalidObject".into())
            }
            Request::PutObject {
                kind,
                key,
                version,
                object,
                expires_at,
            } if *kind == crate::protocol::objkind::ROOT_KEY
                && !root_key_object_valid(key, object) =>
            {
                // ルート鍵は自己証明(key = SHA-256(鍵))。一致しないものは保管しない
                // (put は無認証なので、検証しないと誰でも他人の枠を占有できる)。
                let _ = (version, expires_at);
                Response::Error("InvalidObject".into())
            }
            Request::PutObject {
                kind,
                key,
                version,
                object,
                expires_at,
            } if *kind == crate::protocol::objkind::ATTACHMENT
                && !attachment_object_valid(key, object) =>
            {
                // 内容アドレスに合わないものは保管しない(他人の断片の枠を占有させない)。
                let _ = (version, expires_at);
                Response::Error("InvalidObject".into())
            }
            Request::PutObject {
                kind,
                key,
                version,
                object,
                expires_at,
            } if *kind == crate::protocol::objkind::ROOT_KEY
                || *kind == crate::protocol::objkind::POST
                || *kind == crate::protocol::objkind::ATTACHMENT
                || *kind == crate::protocol::objkind::MOD_FLAG =>
            {
                match node.put_object(*kind, key, *version, object.clone(), *expires_at, t, true) {
                    // ルート鍵・投稿・添付・フラグは内容が変わらないオブジェクト。
                    // 同じ内容の再公開は版に関係なく期限だけを延ばす(投稿者による
                    // 期限前の再公開を可能にする。第三者が同じ内容で延長しても害はない)。
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(format!("{e:?}")),
                }
            }
            Request::PutObject {
                kind,
                key,
                version,
                object,
                expires_at,
            } => match node.put_object(*kind, key, *version, object.clone(), *expires_at, t, false)
            {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(format!("{e:?}")),
            },
            // 運用者が配信を拒否したもの(§23.4)は、在るとも答えない。
            Request::GetObject { kind, key } if node.is_denied(key) => {
                let _ = kind;
                Response::NotFound
            }
            Request::GetObject { kind, key } => {
                match node.objects.get_with_revision(*kind, key, t) {
                    Some((version, revision, object))
                        if !node.is_denied_object_with_revision(
                            *kind, key, version, revision, &object,
                        ) =>
                    {
                        Response::Object { version, object }
                    }
                    _ => Response::NotFound,
                }
            }
            Request::ListObjects {
                kind,
                prefix,
                start,
            } => {
                // 拒否したキー・post_id はページの上限を数える前に除く(ページが短くなって、
                // クライアントが「最後のページ」と誤解しないように)。
                let keys = node.list_objects(
                    *kind,
                    prefix,
                    start.as_deref(),
                    t,
                    kamelio_delivery::objects::MAX_LIST_RESULTS,
                );
                Response::Keys { keys }
            }
            Request::AnnounceNodes { addrs } => {
                node.announce_peers(addrs.iter().cloned(), t);
                Response::Ok
            }
            Request::ListNodes => Response::Nodes {
                addrs: node.list_peers(),
            },
            Request::ListRecent { before } => Response::Keys {
                keys: node.list_recent(before.as_ref(), t),
            },
            Request::SearchRecent { query, .. }
                if query.trim().is_empty()
                    || query.chars().count() > kamelio_delivery::recent::MAX_QUERY_CHARS =>
            {
                Response::Error("InvalidQuery".into())
            }
            Request::SearchRecent { query, before } => Response::Keys {
                keys: node.search_recent(before.as_ref(), query.trim(), t),
            },
            Request::ReactionCounts { keys } => Response::Keys {
                keys: node.reaction_counts(keys, t),
            },
            Request::GetObjects { kind, keys } => {
                // 件数・総バイト数ともに有界(無認証の読み取り集約なので、応答の増幅を
                // フレーム上限以下に抑える)。バジェットを超えた分は省略する — クライアントは
                // 無いのと同じ扱いで他のノードを当たるか取り直す。
                use crate::protocol::{MAX_BATCH_KEYS, MAX_BATCH_OBJECT_BYTES};
                let mut items = Vec::new();
                let mut bytes = 0usize;
                for key in keys.iter().take(MAX_BATCH_KEYS) {
                    if node.is_denied(key) {
                        continue;
                    }
                    let Some((version, revision, object)) =
                        node.objects.get_with_revision(*kind, key, t)
                    else {
                        continue;
                    };
                    if node.is_denied_object_with_revision(
                        *kind, key, version, revision, &object,
                    ) {
                        continue;
                    }
                    if bytes + object.len() > MAX_BATCH_OBJECT_BYTES && !items.is_empty() {
                        break;
                    }
                    bytes += object.len();
                    items.push((key.clone(), version, object));
                }
                Response::Objects { items }
            }
            Request::ListObjectsMulti { kind, items } => {
                // プレフィックスごとに MAX_MULTI_PER_PREFIX 件まで。ごく活発な(あるいは
                // ごみで埋められた)プレフィックスが他のプレフィックスの分を食い潰さない
                // よう、総量の上限は プレフィックス数上限 × プレフィックスあたり上限 に
                // ちょうど等しくなるよう決めてある。列挙自体を上限で止めて、上限を
                // 超えるキーの clone・走査をしない(一括列挙の増幅対策)。続きは開始キーを
                // 進めて取り直す。
                use crate::protocol::{MAX_MULTI_PER_PREFIX, MAX_MULTI_PREFIXES};
                let mut results = Vec::new();
                // 同じプレフィックス・開始キーの重複は 1 回だけ走査する(同じ要求の
                // 繰り返しで post_id 判定などの走査を増幅させない)。応答は要求と同じ形・順。
                let mut cache: std::collections::HashMap<
                    (Vec<u8>, Option<Vec<u8>>),
                    ObjectKeyPage,
                > = std::collections::HashMap::new();
                for (prefix, start) in items.iter().take(MAX_MULTI_PREFIXES) {
                    let cache_key = (prefix.clone(), start.clone());
                    if let Some(keys) = cache.get(&cache_key) {
                        results.push(keys.clone());
                        continue;
                    }
                    let keys = node.list_objects(
                        *kind,
                        prefix,
                        start.as_deref(),
                        t,
                        MAX_MULTI_PER_PREFIX,
                    );
                    cache.insert(cache_key, keys.clone());
                    results.push(keys);
                }
                Response::MultiKeys { results }
            }
        }
    }
}

/// 接続 1 本を処理する。フレームを読み、レスポンスを返すループ。
/// トランスポート固有のタイムアウト設定。TCP はソケットオプション、
/// Tor のように内部で op ごとのタイムアウトを持つストリームは
/// `NoTimeout` で包んで no-op にする。
pub trait IoTimeout {
    fn set_io_timeout(&self, d: Duration) -> std::io::Result<()>;
}

impl IoTimeout for TcpStream {
    fn set_io_timeout(&self, d: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(d))?;
        self.set_write_timeout(Some(d))
    }
}

/// 内部タイムアウト持ちのストリームを包むラッパー(Read/Write は委譲、
/// IoTimeout は no-op — op ごとのタイムアウトが本体に組み込み済みのため)。
pub struct NoTimeout<S>(pub S);

impl<S: Read> Read for NoTimeout<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl<S: Write> Write for NoTimeout<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl<S> IoTimeout for NoTimeout<S> {
    fn set_io_timeout(&self, _d: Duration) -> std::io::Result<()> {
        Ok(())
    }
}

fn handle_conn<S: Read + Write + IoTimeout>(
    mut stream: S,
    node: Arc<Mutex<MailboxNode>>,
    http: Arc<HttpOptions>,
) -> std::io::Result<()> {
    // 低速読み書きによるスレッド占有(slow-loris 系の枯渇)を防ぐ。
    // タイムアウトを設定できない接続は安全側で閉じる(無期限ブロックを避ける)。
    stream.set_io_timeout(IO_TIMEOUT)?;
    let opened = Instant::now();
    let conn_deadline = opened + MAX_CONN_LIFETIME;
    loop {
        if Instant::now() >= conn_deadline {
            return Ok(()); // 寿命切れ。クライアントは再接続する。
        }
        // ヘッダー 4 バイトにも総時間の期限を設ける(1 バイトずつの低速送信で
        // 読み込みごとのタイムアウトを延々とリセットされないように)。
        let hdr_deadline = (Instant::now() + IO_TIMEOUT).min(conn_deadline);
        let len_buf = match read_frame_body_tcp(&mut stream, 4, hdr_deadline) {
            Ok(b) => b,
            Err(_) => return Ok(()), // 切断・期限切れ
        };
        // HTTP(ブラウザ版)はリクエスト行の英大文字で始まる。フレームの長さは
        // 2 MiB 以下なので先頭バイトは必ず 0x00 で、取り違えは起きない。
        if len_buf[0].is_ascii_uppercase() {
            return crate::http::serve_http(&mut stream, &len_buf, &node, &http, conn_deadline);
        }
        let len = u32::from_be_bytes([len_buf[0], len_buf[1], len_buf[2], len_buf[3]]);
        if len > MAX_FRAME_LEN {
            return Ok(()); // 過大フレームは接続を閉じる
        }
        let body_deadline = (Instant::now() + FRAME_DEADLINE).min(conn_deadline);
        let buf = read_frame_body_tcp(&mut stream, len as usize, body_deadline)?;
        let response = match Request::decode(&buf) {
            Ok(req) => NodeServer::handle(&node, &req),
            Err(_) => Response::Error("malformed-request".into()),
        };
        let payload = match response.encode() {
            Ok(p) => p,
            Err(_) => return Ok(()),
        };
        // 応答もフレーム上限に従う(超過はクライアントに拒否されるため、
        // 送らずにエラーを返す)。通常はノード側の取得ページングで収まる。
        let payload = if payload.len() > MAX_FRAME_LEN as usize {
            match Response::Error("response-too-large".into()).encode() {
                Ok(p) => p,
                Err(_) => return Ok(()),
            }
        } else {
            payload
        };
        let frame_len = u32::try_from(payload.len())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"))?;
        // 応答送信にも総時間期限を課す(Slow-Read DoS でスレッドを無期限占有させない)。
        let write_deadline = (Instant::now() + FRAME_DEADLINE).min(conn_deadline);
        write_frame_all_tcp(&mut stream, &frame_len.to_be_bytes(), write_deadline)?;
        write_frame_all_tcp(&mut stream, &payload, write_deadline)?;
    }
}

/// TCP ストリームから総時間期限つきでフレーム本体を受信する。
/// 各 read 前にソケットの read timeout を残り時間以下に縮める。
pub(crate) fn read_frame_body_tcp<S: Read + Write + IoTimeout>(
    stream: &mut S,
    len: usize,
    deadline: Instant,
) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(len.min(READ_CHUNK)));
    let mut chunk = zeroize::Zeroizing::new([0u8; READ_CHUNK]);
    while buf.len() < len {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "frame deadline exceeded",
            ));
        }
        stream.set_io_timeout(remaining.min(IO_TIMEOUT))?;
        let want = (len - buf.len()).min(READ_CHUNK);
        let n = match stream.read(&mut chunk[..want]) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed mid-frame",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

/// TCP ストリームへ総時間期限つきで全バイトを送信する(Slow-Read DoS 対策)。
pub(crate) fn write_frame_all_tcp<S: Read + Write + IoTimeout>(
    stream: &mut S,
    data: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut sent = 0usize;
    while sent < data.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "write deadline exceeded",
            ));
        }
        stream.set_io_timeout(remaining.min(IO_TIMEOUT))?;
        match stream.write(&data[sent..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write response frame",
                ));
            }
            Ok(n) => sent += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// フレーム本体を受信する(テスト用の汎用 Read 版)。宣言長を一括確保せず、受信に応じて伸ばす。
/// `deadline` を過ぎたら打ち切る(低速送信による占有対策)。
#[cfg(test)]
fn read_frame_body<R: Read>(
    stream: &mut R,
    len: usize,
    deadline: Instant,
) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(len.min(READ_CHUNK));
    let mut chunk = [0u8; READ_CHUNK];
    while buf.len() < len {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "frame deadline exceeded",
            ));
        }
        let want = (len - buf.len()).min(READ_CHUNK);
        let n = match stream.read(&mut chunk[..want]) {
            Ok(n) => n,
            // シグナル割り込みは再試行する(read_exact と同じ挙動)。
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed mid-frame",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conn_guard_caps_and_releases() {
        let active = Arc::new(AtomicUsize::new(0));
        let mut guards = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            guards.push(ConnGuard::try_acquire(&active).expect("under cap"));
        }
        assert!(ConnGuard::try_acquire(&active).is_none(), "cap enforced");
        assert_eq!(active.load(Ordering::SeqCst), MAX_CONNECTIONS);
        guards.pop();
        assert!(
            ConnGuard::try_acquire(&active).is_some(),
            "slot released on drop"
        );
    }

    #[test]
    fn frame_body_not_preallocated_and_truncation_detected() {
        // 宣言長 2 MiB だが 10 バイトしか来ない: 一括確保せず EOF で失敗する。
        let mut src: &[u8] = &[7u8; 10];
        let r = read_frame_body(
            &mut src,
            MAX_FRAME_LEN as usize,
            Instant::now() + FRAME_DEADLINE,
        );
        assert!(r.is_err());
        let mut src2: &[u8] = &[7u8; 10];
        let ok = read_frame_body(&mut src2, 10, Instant::now() + FRAME_DEADLINE).unwrap();
        assert_eq!(ok, vec![7u8; 10]);
    }

    #[test]
    fn identical_post_reput_extends_expiry() {
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let put = |object: Vec<u8>, expires_at: u64| Request::PutObject {
            kind: crate::protocol::objkind::POST,
            key: vec![1u8; 56],
            version: 1,
            object,
            expires_at,
        };
        let t = now();
        assert!(matches!(
            NodeServer::handle(&node, &put(b"post".to_vec(), t + 60)),
            Response::Ok
        ));
        // 同じ内容・同じ版の再公開は受理される(期限の延長)。
        assert!(matches!(
            NodeServer::handle(&node, &put(b"post".to_vec(), t + 3600)),
            Response::Ok
        ));
        // 内容が違えば従来どおり同版の差し替えは拒否。
        assert!(matches!(
            NodeServer::handle(&node, &put(b"evil".to_vec(), t + 3600)),
            Response::Error(_)
        ));
    }

    #[test]
    fn root_key_puts_must_be_self_certifying() {
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let vk = kamelio_core::hybrid::HybridSigningKey::generate()
            .verifying_key()
            .to_bytes();
        let id = kamelio_crypto::hash::sha256(&vk).to_vec();
        let put = |key: Vec<u8>, object: Vec<u8>, version: u64| Request::PutObject {
            kind: crate::protocol::objkind::ROOT_KEY,
            key,
            version,
            object,
            expires_at: now() + 3600,
        };
        // 他人のアカウント ID の枠に、一致しない内容(ごみ・攻撃者の鍵)は置けない。
        let r = NodeServer::handle(&node, &put(id.clone(), vec![0u8; 1984], u64::MAX));
        assert!(matches!(r, Response::Error(_)));
        // 自分のハッシュの下でも、検証鍵の長さでない(大きな)任意データは置けない。
        let blob = vec![9u8; 100_000];
        let blob_id = kamelio_crypto::hash::sha256(&blob).to_vec();
        assert!(matches!(
            NodeServer::handle(&node, &put(blob_id, blob, 1)),
            Response::Error(_)
        ));
        // 正しい鍵は置ける。同じ内容の再公開は版に関係なく受理され、期限だけが延びる。
        assert!(matches!(
            NodeServer::handle(&node, &put(id.clone(), vk.clone(), u64::MAX)),
            Response::Ok
        ));
        assert!(matches!(
            NodeServer::handle(&node, &put(id.clone(), vk.clone(), 1)),
            Response::Ok
        ));
        // 他種別には影響しない。
        let other = Request::PutObject {
            kind: crate::protocol::objkind::PROFILE,
            key: id,
            version: 1,
            object: vec![1, 2, 3],
            expires_at: now() + 3600,
        };
        assert!(matches!(NodeServer::handle(&node, &other), Response::Ok));
    }

    #[test]
    fn profile_ext_puts_are_signed_by_the_stored_root_key() {
        use kamelio_core::objects::{ProfileExt, SignedObject};
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let sk = kamelio_core::hybrid::HybridSigningKey::generate();
        let vk = sk.verifying_key().to_bytes();
        let id = kamelio_core::hybrid::key_id_of_bytes(&vk);
        let ext =
            |account: [u8; 32], version: u64, signer: &kamelio_core::hybrid::HybridSigningKey| {
                let p = ProfileExt {
                    account,
                    version,
                    created_at: now(),
                    header_ref: String::new(),
                    pinned: "x".into(),
                    following: None,
                    followers: None,
                    operator_nodes: Vec::new(),
                    legacy_operator_node: false,
                };
                SignedObject::sign(p, signer)
                    .unwrap()
                    .encode_envelope()
                    .unwrap()
            };
        let put = |object: Vec<u8>, version: u64| Request::PutObject {
            kind: crate::protocol::objkind::PROFILE_EXT,
            key: id.to_vec(),
            version,
            object,
            expires_at: now() + 3600,
        };
        let good = ext(id, 5, &sk);
        // ルート鍵を預かっていなければ確かめられないので受け付けない。
        assert!(matches!(
            NodeServer::handle(&node, &put(good.clone(), 5)),
            Response::Error(_)
        ));
        let root = Request::PutObject {
            kind: crate::protocol::objkind::ROOT_KEY,
            key: id.to_vec(),
            version: 1,
            object: vk.clone(),
            expires_at: now() + 3600,
        };
        assert!(matches!(NodeServer::handle(&node, &root), Response::Ok));
        // ごみ・別の鍵の署名・署名と違う版(最大の版で塞ぐ)は置けない。
        assert!(matches!(
            NodeServer::handle(&node, &put(vec![1, 2, 3], u64::MAX)),
            Response::Error(_)
        ));
        let other = kamelio_core::hybrid::HybridSigningKey::generate();
        assert!(matches!(
            NodeServer::handle(&node, &put(ext(id, 5, &other), 5)),
            Response::Error(_)
        ));
        assert!(matches!(
            NodeServer::handle(&node, &put(good.clone(), u64::MAX)),
            Response::Error(_)
        ));
        // 著者の署名した拡張は置け、新しい版で更新できる。
        assert!(matches!(
            NodeServer::handle(&node, &put(good, 5)),
            Response::Ok
        ));
        assert!(matches!(
            NodeServer::handle(&node, &put(ext(id, 6, &sk), 6)),
            Response::Ok
        ));
    }

    #[test]
    fn attachment_objects_are_content_addressed() {
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let blob = vec![7u8; 4096];
        let id = kamelio_crypto::hash::sha256(&blob).to_vec();
        let put = |key: Vec<u8>, object: Vec<u8>, version: u64| Request::PutObject {
            kind: crate::protocol::objkind::ATTACHMENT,
            key,
            version,
            object,
            expires_at: now() + 3600,
        };
        // 内容と合わないキーには置けない(他人の断片の差し替え・占有を防ぐ)。
        assert!(matches!(
            NodeServer::handle(&node, &put(id.clone(), vec![8u8; 4096], 1)),
            Response::Error(_)
        ));
        assert!(matches!(
            NodeServer::handle(&node, &put(vec![1u8; 31], vec![], 1)),
            Response::Error(_)
        ));
        // 正しい内容は置け、同じ内容の再公開は版に関係なく期限の延長として受理される。
        assert!(matches!(
            NodeServer::handle(&node, &put(id.clone(), blob.clone(), 5)),
            Response::Ok
        ));
        assert!(matches!(
            NodeServer::handle(&node, &put(id.clone(), blob.clone(), 1)),
            Response::Ok
        ));
        match NodeServer::handle(
            &node,
            &Request::GetObject {
                kind: crate::protocol::objkind::ATTACHMENT,
                key: id,
            },
        ) {
            Response::Object { object, .. } => assert_eq!(object, blob),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn per_source_cap_and_release() {
        let counts: SourceCounts = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let other: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        let mut gs = Vec::new();
        for _ in 0..MAX_CONNECTIONS_PER_SOURCE {
            gs.push(SourceGuard::try_acquire(&counts, ip).unwrap());
        }
        assert!(SourceGuard::try_acquire(&counts, ip).is_none());
        assert!(SourceGuard::try_acquire(&counts, other).is_some());
        gs.pop();
        assert!(SourceGuard::try_acquire(&counts, ip).is_some());
    }

    #[test]
    fn interrupted_reads_are_retried() {
        struct Flaky(u8, Vec<u8>);
        impl Read for Flaky {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 < 3 {
                    self.0 += 1;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "eintr",
                    ));
                }
                let n = buf.len().min(self.1.len());
                buf[..n].copy_from_slice(&self.1[..n]);
                self.1.drain(..n);
                Ok(n)
            }
        }
        let mut f = Flaky(0, vec![9u8; 10]);
        let out = read_frame_body(&mut f, 10, Instant::now() + FRAME_DEADLINE).unwrap();
        assert_eq!(out, vec![9u8; 10]);
    }

    #[test]
    fn frame_deadline_enforced() {
        let mut src: &[u8] = &[1u8; 100];
        let past = Instant::now() - Duration::from_secs(1);
        assert!(read_frame_body(&mut src, 100, past).is_err());
    }

    #[test]
    fn fetch_budget_fits_frame() {
        // ノードの取得ページ予算 + エンコードのオーバーヘッドがフレーム上限に収まる。
        let worst = kamelio_delivery::node::MAX_FETCH_BYTES + 4096;
        assert!(worst <= MAX_FRAME_LEN as usize);
    }
    fn test_account(now: u64) -> (kamelio_core::account::Account, Vec<u8>, Vec<u8>) {
        use kamelio_core::objects::{DeviceList, SignedObject};
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let root = acc.root().verifying_key().to_bytes();
        let list: DeviceList = acc.initial_device_list(now, 30 * 86400);
        let devices = SignedObject::sign(list, acc.root().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        (acc, root, devices)
    }

    fn test_post(
        acc: &kamelio_core::account::Account,
        seq: u64,
        at: u64,
        post_id: [u8; 32],
        visibility: &str,
        signer: &kamelio_core::hybrid::HybridSigningKey,
    ) -> (Vec<u8>, Vec<u8>) {
        use kamelio_core::objects::{PublicPost, SignedObject};
        let p = PublicPost {
            post_id,
            author_id: acc.account_id(),
            device_id: acc.device().device_id(),
            device_sequence: seq,
            previous_hash: [0u8; 32],
            created_at: at,
            visibility: visibility.into(),
            content: format!("post {seq}"),
            attachment_refs: Vec::new(),
            revision: 0,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let bytes = SignedObject::sign(p, signer)
            .unwrap()
            .encode_envelope()
            .unwrap();
        let mut key = acc.account_id().to_vec();
        key.extend_from_slice(&acc.device().device_id());
        key.extend_from_slice(&(seq + 1).to_be_bytes());
        (key, bytes)
    }

    #[test]
    fn invalid_profile_ext_and_posts_do_not_repeat_hybrid_verification() {
        use kamelio_core::objects::{ProfileExt, SignedObject};
        reset_verify_calls();
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let sk = kamelio_core::hybrid::HybridSigningKey::generate();
        let vk = sk.verifying_key().to_bytes();
        let id = kamelio_core::hybrid::key_id_of_bytes(&vk);
        let ext = |version: u64, signer: &kamelio_core::hybrid::HybridSigningKey| {
            let p = ProfileExt {
                account: id,
                version,
                created_at: now(),
                header_ref: String::new(),
                pinned: "x".into(),
                following: None,
                followers: None,
                operator_nodes: Vec::new(),
                legacy_operator_node: false,
            };
            SignedObject::sign(p, signer)
                .unwrap()
                .encode_envelope()
                .unwrap()
        };
        let put_ext = |object: Vec<u8>, version: u64| Request::PutObject {
            kind: crate::protocol::objkind::PROFILE_EXT,
            key: id.to_vec(),
            version,
            object,
            expires_at: now() + 3600,
        };
        let root = Request::PutObject {
            kind: crate::protocol::objkind::ROOT_KEY,
            key: id.to_vec(),
            version: 1,
            object: vk,
            expires_at: now() + 3600,
        };
        assert!(matches!(NodeServer::handle(&node, &root), Response::Ok));
        let other = kamelio_core::hybrid::HybridSigningKey::generate();
        let bad = ext(5, &other);
        // 無認証で同じ不正オブジェクトを投げ続けても、ハイブリッド検証は 1 回だけ。
        for _ in 0..5 {
            assert!(matches!(
                NodeServer::handle(&node, &put_ext(bad.clone(), 5)),
                Response::Error(_)
            ));
        }
        assert_eq!(verify_calls()[VERIFY_PROFILE_EXT], 1);
        // 正しい署名も一度確かめれば、再公開(期限延長)で検証し直さない。
        let good = ext(5, &sk);
        assert!(matches!(
            NodeServer::handle(&node, &put_ext(good.clone(), 5)),
            Response::Ok
        ));
        assert_eq!(verify_calls()[VERIFY_PROFILE_EXT], 2);
        for _ in 0..5 {
            // 同版のリプレイは保管層の版規則で拒否されるが、署名検証はやり直さない。
            assert!(matches!(
                NodeServer::handle(&node, &put_ext(good.clone(), 5)),
                Response::Error(_)
            ));
        }
        assert_eq!(verify_calls()[VERIFY_PROFILE_EXT], 2);
        // 有効な新しい版は通常どおり検証されて受理される。
        assert!(matches!(
            NodeServer::handle(&node, &put_ext(ext(6, &sk), 6)),
            Response::Ok
        ));
        assert_eq!(verify_calls()[VERIFY_PROFILE_EXT], 3);

        // 投稿: 不正署名の掲載/反応投稿を再送しても検証は 1 回、端末リスト検証も 1 回。
        reset_verify_calls();
        let t = now();
        let (acc, root_bytes, devices_bytes) = test_account(t);
        let acc_id = acc.account_id();
        let exp = t + 3600;
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::ROOT_KEY,
                    key: acc_id.to_vec(),
                    version: 1,
                    object: root_bytes,
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::DEVICE_LIST,
                    key: acc_id.to_vec(),
                    version: 1,
                    object: devices_bytes,
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        let attacker = test_account(t).0;
        let (bad_key, bad_obj) = test_post(
            &acc,
            0,
            t - 5,
            [0x10; 32],
            "listed",
            attacker.device().signing_key(),
        );
        let put_post = |key: &[u8], object: Vec<u8>| Request::PutObject {
            kind: crate::protocol::objkind::POST,
            key: key.to_vec(),
            version: 1,
            object,
            expires_at: exp,
        };
        for _ in 0..5 {
            assert!(matches!(
                NodeServer::handle(&node, &put_post(&bad_key, bad_obj.clone())),
                Response::Ok
            ));
        }
        assert_eq!(verify_calls()[VERIFY_POST], 1);
        assert_eq!(verify_calls()[VERIFY_DEVICES], 1);
        // 同じ不正投稿の再送(期限延長)でも増えない。
        assert!(matches!(
            NodeServer::handle(&node, &put_post(&bad_key, bad_obj)),
            Response::Ok
        ));
        assert_eq!(verify_calls()[VERIFY_POST], 1);
        // 別の不正投稿でも端末リスト検証はキャッシュ、投稿検証は新しい内容なので 1 回増える。
        let (bad_key2, bad_obj2) = test_post(
            &acc,
            1,
            t - 4,
            [0x11; 32],
            "listed",
            attacker.device().signing_key(),
        );
        assert!(matches!(
            NodeServer::handle(&node, &put_post(&bad_key2, bad_obj2)),
            Response::Ok
        ));
        assert_eq!(verify_calls()[VERIFY_POST], 2);
        assert_eq!(verify_calls()[VERIFY_DEVICES], 1);
        // 正当な投稿は検証されて「みんなの投稿」に載る。
        let (good_key, good_obj) = test_post(
            &acc,
            2,
            t - 3,
            [0x12; 32],
            "listed",
            acc.device().signing_key(),
        );
        assert!(matches!(
            NodeServer::handle(&node, &put_post(&good_key, good_obj)),
            Response::Ok
        ));
        assert_eq!(verify_calls()[VERIFY_POST], 3);
        assert_eq!(verify_calls()[VERIFY_DEVICES], 1);
        match NodeServer::handle(&node, &Request::ListRecent { before: None }) {
            Response::Keys { keys } => {
                assert!(keys.iter().any(|(k, _)| *k == good_key));
                assert!(!keys.iter().any(|(k, _)| *k == bad_key || *k == bad_key2));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn put_object_rejects_unknown_kind_bad_key_shape_and_empty_payload() {
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let put = |kind: u64, key: Vec<u8>, version: u64, object: Vec<u8>| Request::PutObject {
            kind,
            key,
            version,
            object,
            expires_at: now() + 3600,
        };
        // 未知の種別。
        assert!(matches!(
            NodeServer::handle(&node, &put(99, vec![1; 32], 1, b"x".to_vec())),
            Response::Error(_)
        ));
        // 空キー・空オブジェクト。
        assert!(matches!(
            NodeServer::handle(&node, &put(1, Vec::new(), 1, b"x".to_vec())),
            Response::Error(_)
        ));
        assert!(matches!(
            NodeServer::handle(&node, &put(1, vec![1; 32], 1, Vec::new())),
            Response::Error(_)
        ));
        // 既知種別のキー長違反(プロフィール 32・バンドル 48・投稿 56)。
        assert!(matches!(
            NodeServer::handle(&node, &put(1, vec![1; 31], 1, b"x".to_vec())),
            Response::Error(_)
        ));
        assert!(matches!(
            NodeServer::handle(&node, &put(3, vec![1; 32], 1, b"x".to_vec())),
            Response::Error(_)
        ));
        assert!(matches!(
            NodeServer::handle(&node, &put(4, vec![1; 55], 1, b"x".to_vec())),
            Response::Error(_)
        ));
        assert!(matches!(
            NodeServer::handle(&node, &put(9, vec![1; 64], 2, b"x".to_vec())),
            Response::Error(_)
        ));
        assert!(node.lock().unwrap().objects.is_empty());
        // 正しい形は受理される。
        assert!(matches!(
            NodeServer::handle(&node, &put(1, vec![1; 32], 1, b"x".to_vec())),
            Response::Ok
        ));
    }

    #[test]
    fn list_objects_multi_stops_at_per_prefix_limit() {
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let t = now();
        let author = [0xAB; 32];
        let device = [0xCD; 16];
        let mut prefix = author.to_vec();
        prefix.extend_from_slice(&device);
        {
            let mut n = node.lock().unwrap();
            for seq in 0u64..200 {
                let mut key = prefix.clone();
                key.extend_from_slice(&seq.to_be_bytes());
                n.objects
                    .put(4, &key, 1, b"x".to_vec(), t + 3600, t)
                    .unwrap();
            }
            // 別プレフィックスも 100 件用意する。
            let other_prefix = [0xEF; 48];
            for seq in 0u64..100 {
                let mut key = other_prefix.to_vec();
                key.extend_from_slice(&seq.to_be_bytes());
                n.objects
                    .put(4, &key, 1, b"x".to_vec(), t + 3600, t)
                    .unwrap();
            }
        }
        let req = Request::ListObjectsMulti {
            kind: crate::protocol::objkind::POST,
            items: vec![
                (prefix.clone(), None),
                ([0xEF; 48].to_vec(), None),
                (prefix, None),
            ],
        };
        match NodeServer::handle(&node, &req) {
            Response::MultiKeys { results } => {
                assert_eq!(results.len(), 3);
                assert_eq!(results[0].len(), crate::protocol::MAX_MULTI_PER_PREFIX);
                assert_eq!(results[1].len(), crate::protocol::MAX_MULTI_PER_PREFIX);
                // 同じプレフィックスの重複要求にも同じ結果を返す。
                assert_eq!(results[0], results[2]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn denied_post_id_blocks_all_read_paths_including_mirrors() {
        let t = now();
        let exp = t + 3600;
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let (acc, root_bytes, devices_bytes) = test_account(t);
        let acc_id = acc.account_id();
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::ROOT_KEY,
                    key: acc_id.to_vec(),
                    version: 1,
                    object: root_bytes,
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::DEVICE_LIST,
                    key: acc_id.to_vec(),
                    version: 1,
                    object: devices_bytes,
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        let post_id = [0x77; 32];
        let signer = acc.device().signing_key();
        // 同じ post_id を別の保存位置(ミラー)にも置く。
        let (k0, p0) = test_post(&acc, 0, t - 5, post_id, "listed", signer);
        let (k1, p1) = test_post(&acc, 1, t - 4, post_id, "listed", signer);
        let (k2, p2) = test_post(&acc, 2, t - 3, post_id, "listed", signer);
        for (k, p) in [(&k0, p0), (&k1, p1.clone())] {
            assert!(matches!(
                NodeServer::handle(
                    &node,
                    &Request::PutObject {
                        kind: crate::protocol::objkind::POST,
                        key: k.clone(),
                        version: 1,
                        object: p,
                        expires_at: exp,
                    }
                ),
                Response::Ok
            ));
        }
        // post_id で拒否する(アカウント接頭辞ではない)。既存のミラーは隔離される。
        let _ = node
            .lock()
            .unwrap()
            .set_denied_objects(Vec::new(), vec![post_id], t);
        // 拒否後に直接置かれたミラーも取得・一覧で除外される(put_object は拒否する)。
        node.lock()
            .unwrap()
            .objects
            .put(4, &k2, 1, p2, exp, t)
            .unwrap();
        for k in [&k0, &k1, &k2] {
            match NodeServer::handle(
                &node,
                &Request::GetObject {
                    kind: crate::protocol::objkind::POST,
                    key: k.clone(),
                },
            ) {
                Response::NotFound => {}
                other => panic!("denied post must be NotFound, got {other:?}"),
            }
        }
        match NodeServer::handle(
            &node,
            &Request::GetObjects {
                kind: crate::protocol::objkind::POST,
                keys: vec![k0.clone(), k1.clone(), k2.clone()],
            },
        ) {
            Response::Objects { items } => assert!(items.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
        match NodeServer::handle(
            &node,
            &Request::ListObjects {
                kind: crate::protocol::objkind::POST,
                prefix: k0[..48].to_vec(),
                start: None,
            },
        ) {
            Response::Keys { keys } => assert!(keys.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
        match NodeServer::handle(
            &node,
            &Request::ListObjectsMulti {
                kind: crate::protocol::objkind::POST,
                items: vec![
                    (k0[..48].to_vec(), None),
                    (k0[..48].to_vec(), None),
                ],
            },
        ) {
            Response::MultiKeys { results } => {
                assert_eq!(results.len(), 2);
                assert!(results[0].is_empty());
                assert!(results[1].is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
        match NodeServer::handle(&node, &Request::ListRecent { before: None }) {
            Response::Keys { keys } => assert!(keys.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
        match NodeServer::handle(
            &node,
            &Request::SearchRecent {
                query: "post".into(),
                before: None,
            },
        ) {
            Response::Keys { keys } => assert!(keys.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
        match NodeServer::handle(
            &node,
            &Request::ReactionCounts {
                keys: vec![k0.clone(), k1.clone()],
            },
        ) {
            Response::Keys { keys } => {
                assert_eq!(keys.len(), 2);
                assert!(keys.iter().all(|(_, v)| *v == 0));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn positive_verification_cache_rejects_expired_device_list_payload() {
        use kamelio_core::objects::SignedObject;
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let t = now();
        let exp = t + 3600;

        // 期限内の端末リスト: 正のキャッシュヒットで署名検証を省いて索引に入る。
        let (acc, root_bytes, devices_bytes) = test_account(t);
        let acc_id = acc.account_id();
        for (kind, object) in [
            (crate::protocol::objkind::ROOT_KEY, root_bytes.clone()),
            (crate::protocol::objkind::DEVICE_LIST, devices_bytes.clone()),
        ] {
            assert!(matches!(
                NodeServer::handle(
                    &node,
                    &Request::PutObject {
                        kind,
                        key: acc_id.to_vec(),
                        version: 1,
                        object,
                        expires_at: exp,
                    }
                ),
                Response::Ok
            ));
        }
        let payload_exp = kamelio_delivery::recent::device_list_payload_expiry(&devices_bytes)
            .expect("device list payload expiry");
        let ctx = verification_context(
            &kamelio_crypto::hash::sha256(&root_bytes),
            &kamelio_crypto::hash::sha256(&devices_bytes),
            payload_exp,
        );
        let (good_key, good_obj) = test_post(
            &acc,
            0,
            t - 10,
            [0x31; 32],
            "listed",
            acc.device().signing_key(),
        );
        let good_hash = kamelio_crypto::hash::sha256(&good_obj);
        node.lock()
            .unwrap()
            .verification_cache_put(
                kamelio_delivery::node::VERIFY_DOMAIN_POST,
                &good_key,
                &good_hash,
                &ctx,
                true,
                t,
                payload_exp,
            );
        reset_verify_calls();
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::POST,
                    key: good_key.clone(),
                    version: 1,
                    object: good_obj,
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        assert_eq!(verify_calls()[VERIFY_POST], 0);
        match NodeServer::handle(&node, &Request::ListRecent { before: None }) {
            Response::Keys { keys } => assert!(keys.iter().any(|(k, _)| *k == good_key)),
            other => panic!("unexpected {other:?}"),
        }

        // 保管期限は長いが、端末リストの署名ペイロードが既に期限切れのケース。
        // 正のキャッシュが残っていても期限後のヒットを認めず、索引に入れない。
        let bad_acc = kamelio_core::account::Account::create(t).unwrap().account;
        let bad_id = bad_acc.account_id();
        let bad_root = bad_acc.root().verifying_key().to_bytes();
        let expired_list = bad_acc.initial_device_list(t - 10, 5);
        let bad_devices = SignedObject::sign(expired_list, bad_acc.root().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        for (kind, object) in [
            (crate::protocol::objkind::ROOT_KEY, bad_root.clone()),
            (crate::protocol::objkind::DEVICE_LIST, bad_devices.clone()),
        ] {
            assert!(matches!(
                NodeServer::handle(
                    &node,
                    &Request::PutObject {
                        kind,
                        key: bad_id.to_vec(),
                        version: 1,
                        object,
                        expires_at: exp,
                    }
                ),
                Response::Ok
            ));
        }
        let bad_exp = kamelio_delivery::recent::device_list_payload_expiry(&bad_devices)
            .expect("expired payload expiry");
        assert!(bad_exp <= t);
        // 保管期限(storage TTL)自体は十分先まで有効。
        assert!(node
            .lock()
            .unwrap()
            .objects
            .get(crate::protocol::objkind::DEVICE_LIST, &bad_id, t)
            .is_some());
        let bad_ctx = verification_context(
            &kamelio_crypto::hash::sha256(&bad_root),
            &kamelio_crypto::hash::sha256(&bad_devices),
            bad_exp,
        );
        let (bad_key, bad_obj) = test_post(
            &bad_acc,
            0,
            t - 10,
            [0x32; 32],
            "listed",
            bad_acc.device().signing_key(),
        );
        let bad_hash = kamelio_crypto::hash::sha256(&bad_obj);
        node.lock()
            .unwrap()
            .verification_cache_put(
                kamelio_delivery::node::VERIFY_DOMAIN_POST,
                &bad_key,
                &bad_hash,
                &bad_ctx,
                true,
                t,
                bad_exp,
            );
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::POST,
                    key: bad_key.clone(),
                    version: 1,
                    object: bad_obj,
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        match NodeServer::handle(&node, &Request::ListRecent { before: None }) {
            Response::Keys { keys } => {
                assert!(keys.iter().any(|(k, _)| *k == good_key));
                assert!(!keys.iter().any(|(k, _)| *k == bad_key));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn exhausted_permits_defer_post_indexing_until_next_request() {
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let t = now();
        let exp = t + 3600;
        let (acc, root_bytes, devices_bytes) = test_account(t);
        let acc_id = acc.account_id();
        for (kind, object) in [
            (crate::protocol::objkind::ROOT_KEY, root_bytes),
            (crate::protocol::objkind::DEVICE_LIST, devices_bytes),
        ] {
            assert!(matches!(
                NodeServer::handle(
                    &node,
                    &Request::PutObject {
                        kind,
                        key: acc_id.to_vec(),
                        version: 1,
                        object,
                        expires_at: exp,
                    }
                ),
                Response::Ok
            ));
        }
        // 秒の境界を避けて、現在の 1 秒窓の検証許可証を使い切る。
        loop {
            let ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
                % 1000;
            if ms < 200 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        {
            let mut n = node.lock().unwrap();
            let t0 = now();
            while n.take_verification_permit(t0) {}
        }
        let (key, obj) = test_post(
            &acc,
            0,
            t - 5,
            [0x33; 32],
            "listed",
            acc.device().signing_key(),
        );
        // 保管は成功するが、検証許可証が無いので索引へはまだ入らない(再試行待ち)。
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::POST,
                    key: key.clone(),
                    version: 1,
                    object: obj,
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        match NodeServer::handle(&node, &Request::ListRecent { before: None }) {
            Response::Keys { keys } => assert!(!keys.iter().any(|(k, _)| *k == key)),
            other => panic!("unexpected {other:?}"),
        }
        // 次の 1 秒窓で次のリクエストを処理すると、保留した投稿が索引へ入る。
        std::thread::sleep(Duration::from_millis(1100));
        match NodeServer::handle(&node, &Request::ListRecent { before: None }) {
            Response::Keys { keys } => assert!(keys.iter().any(|(k, _)| *k == key)),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn exhausted_permits_retry_backlog_on_later_request() {
        use kamelio_core::objects::{DeviceList, SignedObject};
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let t = now();
        let exp = t + 3600;
        let acc = kamelio_core::account::Account::create(t).unwrap().account;
        let acc_id = acc.account_id();
        let root_bytes = acc.root().verifying_key().to_bytes();
        let list: DeviceList = acc.initial_device_list(t, 30 * 86400);
        let devices_bytes = SignedObject::sign(list, acc.root().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        // 身元より先に投稿(掲載希望)が届く。
        let (key, obj) = test_post(
            &acc,
            0,
            t - 5,
            [0x44; 32],
            "listed",
            acc.device().signing_key(),
        );
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::POST,
                    key: key.clone(),
                    version: 1,
                    object: obj,
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        // 秒の境界を避けて、現在の 1 秒窓の検証許可証を使い切る。
        loop {
            let ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
                % 1000;
            if ms < 200 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        {
            let mut n = node.lock().unwrap();
            let t0 = now();
            while n.take_verification_permit(t0) {}
        }
        // 身元の put で取り込み直しが走るが、許可証が無いので後回しになる。
        for (kind, object) in [
            (crate::protocol::objkind::ROOT_KEY, root_bytes),
            (crate::protocol::objkind::DEVICE_LIST, devices_bytes),
        ] {
            assert!(matches!(
                NodeServer::handle(
                    &node,
                    &Request::PutObject {
                        kind,
                        key: acc_id.to_vec(),
                        version: 1,
                        object,
                        expires_at: exp,
                    }
                ),
                Response::Ok
            ));
        }
        assert!(node.lock().unwrap().backlog_more(&acc_id));
        match NodeServer::handle(&node, &Request::ListRecent { before: None }) {
            Response::Keys { keys } => assert!(!keys.iter().any(|(k, _)| *k == key)),
            other => panic!("unexpected {other:?}"),
        }
        // 次の 1 秒窓で(新しい ROOT_KEY/DEVICE_LIST の put を待たずに)後続の
        // リクエストが取り込み直しを再試行し、投稿を索引へ入れる。
        std::thread::sleep(Duration::from_millis(1100));
        match NodeServer::handle(&node, &Request::ListRecent { before: None }) {
            Response::Keys { keys } => assert!(keys.iter().any(|(k, _)| *k == key)),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn denied_post_id_keeps_deletion_marker_hidden_across_read_paths() {
        use kamelio_core::objects::{PublicPost, SignedObject};
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let t = now();
        let exp = t + 3600;
        let (acc, root_bytes, devices_bytes) = test_account(t);
        let acc_id = acc.account_id();
        for (kind, object) in [
            (crate::protocol::objkind::ROOT_KEY, root_bytes),
            (crate::protocol::objkind::DEVICE_LIST, devices_bytes),
        ] {
            assert!(matches!(
                NodeServer::handle(
                    &node,
                    &Request::PutObject {
                        kind,
                        key: acc_id.to_vec(),
                        version: 1,
                        object,
                        expires_at: exp,
                    }
                ),
                Response::Ok
            ));
        }
        let post_id = [0x88; 32];
        let signer = acc.device().signing_key();
        let (key, post) = test_post(&acc, 0, t - 5, post_id, "listed", signer);
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::POST,
                    key: key.clone(),
                    version: 1,
                    object: post,
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        // 著者の署名した削除(dl:)を確かめた投稿を置く(印の put の認可)。
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let target_ref = format!(
            "{}.{}.{}.{}",
            hex(&acc.account_id()),
            hex(&acc.device().device_id()),
            0u64,
            hex(&post_id)
        );
        let tomb = PublicPost {
            post_id: [0x99; 32],
            author_id: acc.account_id(),
            device_id: acc.device().device_id(),
            device_sequence: 1,
            previous_hash: [0u8; 32],
            created_at: t - 4,
            visibility: "public".into(),
            content: String::new(),
            attachment_refs: vec![format!("dl:{target_ref}")],
            revision: 1,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let tomb_bytes = SignedObject::sign(tomb, signer)
            .unwrap()
            .encode_envelope()
            .unwrap();
        let mut tomb_key = acc_id.to_vec();
        tomb_key.extend_from_slice(&acc.device().device_id());
        tomb_key.extend_from_slice(&2u64.to_be_bytes());
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::POST,
                    key: tomb_key,
                    version: 1,
                    object: tomb_bytes,
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        // post_id 拒否で隔離し、その後の削除の印(版 2)へ置き換えても配信しない。
        let _ = node
            .lock()
            .unwrap()
            .set_denied_objects(Vec::new(), vec![post_id], t);
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::PutObject {
                    kind: crate::protocol::objkind::POST,
                    key: key.clone(),
                    version: 2,
                    object: kamelio_delivery::node::DELETED_MARKER.to_vec(),
                    expires_at: exp,
                }
            ),
            Response::Ok
        ));
        let assert_hidden = |node: &Arc<Mutex<MailboxNode>>| {
            match NodeServer::handle(
                node,
                &Request::GetObject {
                    kind: crate::protocol::objkind::POST,
                    key: key.clone(),
                },
            ) {
                Response::NotFound => {}
                other => panic!("denied marker must be NotFound, got {other:?}"),
            }
            match NodeServer::handle(
                node,
                &Request::GetObjects {
                    kind: crate::protocol::objkind::POST,
                    keys: vec![key.clone()],
                },
            ) {
                Response::Objects { items } => assert!(items.is_empty()),
                other => panic!("unexpected {other:?}"),
            }
            match NodeServer::handle(
                node,
                &Request::ListObjects {
                    kind: crate::protocol::objkind::POST,
                    prefix: key[..32].to_vec(),
                    start: None,
                },
            ) {
                Response::Keys { keys } => assert!(!keys.iter().any(|(k, _)| *k == key)),
                other => panic!("unexpected {other:?}"),
            }
            match NodeServer::handle(
                node,
                &Request::ListObjectsMulti {
                    kind: crate::protocol::objkind::POST,
                    items: vec![(key[..32].to_vec(), None)],
                },
            ) {
                Response::MultiKeys { results } => {
                    assert_eq!(results.len(), 1);
                    assert!(!results[0].iter().any(|(k, _)| *k == key));
                }
                other => panic!("unexpected {other:?}"),
            }
        };
        assert_hidden(&node);
        // 拒否解除で印が配信へ戻り、再度 post_id 拒否すると既に印のキーも隠れる。
        let _ = node
            .lock()
            .unwrap()
            .set_denied_objects(Vec::new(), Vec::new(), t + 1);
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::GetObject {
                    kind: crate::protocol::objkind::POST,
                    key: key.clone(),
                }
            ),
            Response::Object { version: 2, .. }
        ));
        let _ = node
            .lock()
            .unwrap()
            .set_denied_objects(Vec::new(), vec![post_id], t + 2);
        assert_hidden(&node);
        // キー接頭辞で削除の印のキー自体を拒否した場合も隠れる。
        let _ = node
            .lock()
            .unwrap()
            .set_denied_objects(Vec::new(), Vec::new(), t + 3);
        let _ = node
            .lock()
            .unwrap()
            .set_denied_objects(vec![key.clone()], Vec::new(), t + 4);
        assert_hidden(&node);
    }

    #[test]
    fn denied_post_id_marker_stays_hidden_and_quarantined_after_restart() {
        use kamelio_core::objects::{PublicPost, SignedObject};
        let path = std::env::temp_dir().join(format!(
            "kamelio-server-marker-restart-{}-{}.journal",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let t = now();
        let exp = t + 3600;
        let (acc, root_bytes, devices_bytes) = test_account(t);
        let acc_id = acc.account_id();
        let signer = acc.device().signing_key();
        let post_id = [0x8bu8; 32];
        let (key, post) = test_post(&acc, 0, t - 5, post_id, "listed", signer);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let target_ref = format!(
            "{}.{}.{}.{}",
            hex(&acc.account_id()),
            hex(&acc.device().device_id()),
            0u64,
            hex(&post_id)
        );
        let tomb = PublicPost {
            post_id: [0x9a; 32],
            author_id: acc_id,
            device_id: acc.device().device_id(),
            device_sequence: 1,
            previous_hash: [0u8; 32],
            created_at: t - 4,
            visibility: "public".into(),
            content: String::new(),
            attachment_refs: vec![format!("dl:{target_ref}")],
            revision: 1,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let tomb_bytes = SignedObject::sign(tomb, signer)
            .unwrap()
            .encode_envelope()
            .unwrap();
        let mut tomb_key = acc_id.to_vec();
        tomb_key.extend_from_slice(&acc.device().device_id());
        tomb_key.extend_from_slice(&2u64.to_be_bytes());
        {
            let raw = kamelio_delivery::journal::open_node(&path, t).unwrap();
            let server = NodeServer::new(raw);
            let node = server.node();
            let put = |kind: u64, key: Vec<u8>, version: u64, object: Vec<u8>| Request::PutObject {
                kind,
                key,
                version,
                object,
                expires_at: exp,
            };
            for req in [
                put(
                    crate::protocol::objkind::ROOT_KEY,
                    acc_id.to_vec(),
                    1,
                    root_bytes,
                ),
                put(
                    crate::protocol::objkind::DEVICE_LIST,
                    acc_id.to_vec(),
                    1,
                    devices_bytes,
                ),
                put(crate::protocol::objkind::POST, key.clone(), 1, post),
                put(crate::protocol::objkind::POST, tomb_key, 1, tomb_bytes),
            ] {
                assert!(matches!(NodeServer::handle(&node, &req), Response::Ok));
            }
            let _ = node
                .lock()
                .unwrap()
                .set_denied_objects(Vec::new(), vec![post_id], now());
            assert!(matches!(
                NodeServer::handle(
                    &node,
                    &put(
                        crate::protocol::objkind::POST,
                        key.clone(),
                        2,
                        kamelio_delivery::node::DELETED_MARKER.to_vec(),
                    )
                ),
                Response::Ok
            ));
            assert!(node
                .lock()
                .unwrap()
                .objects
                .get_including_quarantined(
                    crate::protocol::objkind::POST,
                    &key,
                    now()
                )
                .is_some());
        }
        // 再起動後に同じ post_id 拒否を適用しても、印の同一性が復元されて隔離は
        // 解除されない。取得・一覧は印を返さない。
        let mut raw = kamelio_delivery::journal::open_node(&path, now()).unwrap();
        let _ = raw.set_denied_objects(Vec::new(), vec![post_id], now());
        let stored = raw
            .objects
            .get_including_quarantined(crate::protocol::objkind::POST, &key, now())
            .expect("marker must be journaled");
        assert_eq!(stored.0, 2);
        assert_eq!(stored.1, kamelio_delivery::node::DELETED_MARKER.to_vec());
        let mut quarantined = None;
        raw.objects.for_each_kind(crate::protocol::objkind::POST, |k, o| {
            if k == key.as_slice() {
                quarantined = Some(o.quarantined);
            }
        });
        assert_eq!(quarantined, Some(true));
        let server = NodeServer::new(raw);
        let node = server.node();
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::GetObject {
                    kind: crate::protocol::objkind::POST,
                    key: key.clone(),
                }
            ),
            Response::NotFound
        ));
        match NodeServer::handle(
            &node,
            &Request::GetObjects {
                kind: crate::protocol::objkind::POST,
                keys: vec![key.clone()],
            },
        ) {
            Response::Objects { items } => assert!(items.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
        match NodeServer::handle(
            &node,
            &Request::ListObjects {
                kind: crate::protocol::objkind::POST,
                prefix: key[..32].to_vec(),
                start: None,
            },
        ) {
            Response::Keys { keys } => assert!(!keys.iter().any(|(k, _)| *k == key)),
            other => panic!("unexpected {other:?}"),
        }
        {
            let n = node.lock().unwrap();
            let mut quarantined = None;
            n.objects
                .for_each_kind(crate::protocol::objkind::POST, |k, o| {
                    if k == key.as_slice() {
                        quarantined = Some(o.quarantined);
                    }
                });
            assert_eq!(quarantined, Some(true));
        }
        // 拒否を外せば版 2 の印だけが戻り、版 1 の投稿は復活しない。
        let _ = node
            .lock()
            .unwrap()
            .set_denied_objects(Vec::new(), Vec::new(), now() + 1);
        assert!(matches!(
            NodeServer::handle(
                &node,
                &Request::GetObject {
                    kind: crate::protocol::objkind::POST,
                    key: key.clone(),
                }
            ),
            Response::Object { version: 2, .. }
        ));
        drop(server);
        drop(node);
        let _ = std::fs::remove_file(&path);
    }

}
