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
        Ok(n) => n.restored_backlog(keys, t),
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
            Self::index_post(node, key, object);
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
        let Ok(signed) = SignedObject::<ProfileExt>::decode_envelope(object) else {
            return false;
        };
        if signed.payload.account[..] != key[..] || signed.payload.version != version {
            return false;
        }
        let root = match node.lock() {
            Ok(mut n) => n
                .objects
                .get(crate::protocol::objkind::ROOT_KEY, key, now())
                .map(|(_, o)| o),
            Err(_) => return false,
        };
        let Some(root) = root else { return false };
        let Ok(vk) = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&root) else {
            return false;
        };
        signed.verify(&vk).is_ok()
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
            Ok(mut n) => n.listed_backlog(author, t),
            Err(_) => return false,
        };
        let Some(b) = backlog else { return false };
        let more = b.more;
        // 署名の検証(重い)はロックの外で。端末リストは 1 回だけ確かめて使い回す。
        let Some(devices) = recent::verify_devices(&b.root, &b.devices, t) else {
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
            }
            return false;
        };
        let mut rejected: Vec<Vec<u8>> = Vec::new();
        let mut verified = Vec::new();
        for (k, p) in &b.listed {
            match recent::verify_listed_with(k, p, &devices, t) {
                Some((a, at)) => verified.push((k, p, a, at)),
                None => rejected.push(k.clone()),
            }
        }
        // 身元より先に届いていた反応も数に入れる(古い順)。
        let mut reacted = Vec::new();
        for (k, p) in &b.reactions {
            match recent::verify_post_with(k, p, &devices, t) {
                Some(o) => reacted.push((k, p, o)),
                None => rejected.push(k.clone()),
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
        more
    }

    /// put された投稿を索引に入れる: 掲載を希望する投稿は「みんなの投稿」に、反応(いいね・
    /// リポスト・返信・削除)を含む投稿は反応の数に。署名の検証(重い)はロックの外で、
    /// 両方に入る投稿(掲載つきの返信・引用など)でも端末リストと投稿の署名は 1 回だけ確かめる。
    fn index_post(node: &Arc<Mutex<MailboxNode>>, key: &[u8], object: &[u8]) {
        use kamelio_core::objects::{PublicPost, SignedObject};
        use kamelio_delivery::{reactions, recent};
        let listed = recent::listed_candidate(key, object);
        let reacts = SignedObject::<PublicPost>::decode_envelope(object)
            .map(|o| reactions::has_reactions(&o.payload))
            .unwrap_or(false);
        if listed.is_none() && !reacts {
            return;
        }
        let t = now();
        let (need_listed, need_react, inputs) = match node.lock() {
            Ok(n) => {
                // 載っている投稿・取り込み済みの反応の再 put(期限延長)では検証し直さない
                // (無認証で重い検証を繰り返させない)。
                let need_listed = listed.is_some_and(|(_, at)| !n.recent_contains(key, at));
                let need_react = reacts && !n.reaction_seen(key);
                if !need_listed && !need_react {
                    return;
                }
                (
                    need_listed,
                    need_react,
                    n.listed_verification_inputs(key, t),
                )
            }
            Err(_) => return,
        };
        let Some((root_bytes, devices_bytes)) = inputs else {
            return;
        };
        let Some(devices) = recent::verify_devices(&root_bytes, &devices_bytes, t) else {
            return;
        };
        let Some(obj) = recent::verify_post_with(key, object, &devices, t) else {
            return;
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
            // オブジェクトキーの形を種別ごとに検査する(それ以外は一覧を乱すだけのごみ)。
            // 投稿: 著者(32) ‖ 端末(16) ‖ 連番(8) = 56、ModList: アカウント(32)、
            // ModFlag: アカウント(32) ‖ 内容ハッシュ(32) = 64。ModFlag の版は 1 固定で、
            // 大きな版番号を先に置いて正当な再公開を実質無効化させない。
            Request::PutObject {
                kind, key, version, ..
            } if (*kind == crate::protocol::objkind::POST && key.len() != 56)
                || (*kind == crate::protocol::objkind::MOD_LIST && key.len() != 32)
                || (*kind == crate::protocol::objkind::MOD_FLAG
                    && (key.len() != 64 || *version != 1)) =>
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
            Request::GetObject { kind, key } => match node.objects.get(*kind, key, t) {
                Some((version, object)) => Response::Object { version, object },
                None => Response::NotFound,
            },
            Request::ListObjects {
                kind,
                prefix,
                start,
            } => {
                // 拒否したキーはページの上限を数える前に除く(ページが短くなって、
                // クライアントが「最後のページ」と誤解しないように)。
                let denied = node.denied_prefixes().to_vec();
                let keys =
                    node.objects
                        .list_from_filtered(*kind, prefix, start.as_deref(), t, |k| {
                            !denied.iter().any(|p| k.starts_with(p))
                        });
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
                    let Some((version, object)) = node.objects.get(*kind, key, t) else {
                        continue;
                    };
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
                // ちょうど等しくなるよう決めてある(先にプレフィックスごとの上限が効くので
                // 打ち切りの検査は「ちょうど上限件数返ったか」だけでよい)。続きは開始キーを
                // 進めて取り直す。
                use crate::protocol::{MAX_MULTI_PER_PREFIX, MAX_MULTI_PREFIXES};
                let denied = node.denied_prefixes().to_vec();
                let mut results = Vec::new();
                for (prefix, start) in items.iter().take(MAX_MULTI_PREFIXES) {
                    let keys =
                        node.objects
                            .list_from_filtered(*kind, prefix, start.as_deref(), t, |k| {
                                !denied.iter().any(|p| k.starts_with(p))
                            });
                    results.push(keys.into_iter().take(MAX_MULTI_PER_PREFIX).collect());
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
}
