//! ワイヤプロトコル — リクエスト/レスポンスのエンコード。
//!
//! メールボックス識別子は端末のマスター秘密から導出される推測不能な
//! 値とし、登録自体はケイパビリティ鍵の提示で認証する(§18.4)。
//! 既存メールボックスの鍵上書きは旧鍵での証明を要求し、乗っ取りを防ぐ。

use kamelio_cbor::Value;
use kamelio_core::error::{CoreError, CoreResult};
use kamelio_crypto::hash::sha256;
use kamelio_crypto::mac::HMAC_LEN;

/// フレームの最大サイズ(2 MiB)。エンベロープ上限 + オーバーヘッド。
pub const MAX_FRAME_LEN: u32 = 2 * 1024 * 1024;

/// オブジェクトストアの種別(§7.2/§19.1 の配布基盤)。
///
/// 公開オブジェクトは署名済みで自己検証可能なため、ノードは内容を
/// 信用しない。ノード側は版の単調増加だけを強制し、巻き戻しによる
/// 差し替えを配布層でも防ぐ。
pub mod objkind {
    /// プロフィール(§7.2)。key = account_id(32B)。
    pub const PROFILE: u64 = 1;
    /// 端末リスト(§17)。key = account_id(32B)。
    pub const DEVICE_LIST: u64 = 2;
    /// プレキーバンドル(§16)。key = account_id(32B) || device_id(16B)。
    pub const BUNDLE: u64 = 3;
    /// 公開投稿(§19)。key = author_id(32B) || device_id(16B) || seq(8B BE)。
    /// 連番はビッグエンディアン固定幅なので、プレフィックス列挙で
    /// 著者・端末ごとに連番順に並ぶ。
    pub const POST: u64 = 4;
    /// ルート検証鍵(初回コンタクトの発見用)。key = account_id(32B)。
    /// 値はハイブリッド検証鍵のエンコード列そのもの。アカウント ID は
    /// `key_id(ルート検証鍵)` なので、受信者は SHA-256 の照合だけで真正性を
    /// 検証できる(署名不要の自己証明)。既存種別の形式は変えないため、
    /// この種別を知らない旧クライアントとも互換。
    pub const ROOT_KEY: u64 = 5;
    /// 暗号化添付の断片(§21)。key = SHA-256(断片)(32B)の内容アドレス。
    /// 中身は添付の暗号文(またはその断片の目録)で、復号鍵はノードに渡らない。
    /// 対応ノードは key と内容の一致を検査し、同じ内容の再公開を期限の延長として
    /// 受理する。未対応の古いノードでも保管はできる(取得側がハッシュを照合する)。
    pub const ATTACHMENT: u64 = 6;
    /// プロフィールの拡張(ヘッダー画像・固定投稿、ルート鍵で署名)。key = account_id(32B)。
    pub const PROFILE_EXT: u64 = 7;
    /// 共有モデレーションリスト(docs/spec/moderation.md)。key = account_id(32B)。
    pub const MOD_LIST: u64 = 8;
    /// モデレーションフラグ(不変)。key = account_id(32B) || SHA-256(envelope)(32B)。
    pub const MOD_FLAG: u64 = 9;
}

/// 投稿オブジェクトのキーを組み立てる。
pub fn post_key(author: &[u8; 32], device: &[u8; 16], seq: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(56);
    k.extend_from_slice(author);
    k.extend_from_slice(device);
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

/// バンドルオブジェクトのキーを組み立てる。
pub fn bundle_key(account: &[u8; 32], device: &[u8; 16]) -> Vec<u8> {
    let mut k = Vec::with_capacity(48);
    k.extend_from_slice(account);
    k.extend_from_slice(device);
    k
}

/// メールボックス識別子を導出する。
///
/// マスター秘密からの一方向導出なので、id からマスターは逆算できず、
/// id を知らない第三者はメールボックスにアクセスできない。
/// 預け先(ノード)ごとに分離される(§7.2)。
pub fn mailbox_id_for(master: &[u8; 32], node_id: &[u8]) -> [u8; 32] {
    let mut v = Vec::with_capacity(node_id.len() + 24);
    v.extend_from_slice(b"kamelio-mailbox-id-v1");
    v.extend_from_slice(node_id);
    kamelio_crypto::mac::hmac_sha256(master, &v)
}

/// 操作種別。
#[derive(Clone, PartialEq)]
pub enum Request {
    /// チャレンジ発行要求。
    Challenge,
    /// メールボックス登録。既存メールボックスの鍵上書き時は、旧 delete
    /// ケイパビリティでの証明(チャレンジ応答)を添える。新規登録では不要。
    Register {
        mailbox_id: Vec<u8>,
        read: [u8; 32],
        ack: [u8; 32],
        delete: [u8; 32],
        /// 上書き証明。(challenge, expiry, proof)。proof は旧 delete
        /// ケイパビリティで MailboxOp::Delete として計算する。
        overwrite_proof: Option<([u8; 32], u64, [u8; HMAC_LEN])>,
        /// 新規登録の計算証明(§23.5)。(challenge, expiry, nonce)。ノードが
        /// 要求するときだけ付ける。追加の任意フィールドなので、古いノードは無視する。
        pow: Option<([u8; 32], u64, u64)>,
    },
    /// 暗号文の預け入れ。
    Deposit {
        mailbox_id: Vec<u8>,
        blob: Vec<u8>,
        expires_at: u64,
    },
    /// 取得。
    Fetch {
        mailbox_id: Vec<u8>,
        challenge: [u8; 32],
        expiry: u64,
        proof: [u8; HMAC_LEN],
    },
    /// 受領確認/削除。
    Remove {
        op: RemoveOp,
        mailbox_id: Vec<u8>,
        ids: Vec<[u8; 32]>,
        challenge: [u8; 32],
        expiry: u64,
        proof: [u8; HMAC_LEN],
    },
    /// 公開オブジェクトの保管(§7.2/§19.1)。
    ///
    /// 認証はしない — オブジェクトは署名済みで自己検証可能であり、
    /// ノードは版の単調増加のみを強制する。スパム対策はサイズ上限と
    /// 期限で行う(レート制限は運用レイヤ)。
    PutObject {
        kind: u64,
        key: Vec<u8>,
        version: u64,
        object: Vec<u8>,
        expires_at: u64,
    },
    /// 公開オブジェクトの取得。
    GetObject { kind: u64, key: Vec<u8> },
    /// キーのプレフィックス列挙(投稿タイムラインの収集用)。
    ///
    /// 公開投稿は公開情報なので列挙に認証は要らない。
    /// `start` があれば、そのキー以上から列挙する(ページングと新着の取得用)。
    /// 任意フィールドなので、古いノードは無視して先頭から返す。
    ListObjects {
        kind: u64,
        prefix: Vec<u8>,
        start: Option<Vec<u8>>,
    },
    /// ノードアドレスの告知(ピア交換、PEX)。
    ///
    /// 認証はしない — 誤情報の影響は可用性だけであり、オブジェクトの
    /// 検証はすべてクライアント側の暗号検証で閉じる。テーブルは有界で、
    /// 形式検査を通ったアドレスだけを保存する。
    AnnounceNodes { addrs: Vec<String> },
    /// 既知ノードアドレスの一覧要求。
    ListNodes,
    /// 「みんなの投稿」の一覧(投稿者が掲載を選び、ノードが署名を確かめた投稿)。
    /// 応答は `Keys` で、新しい順・`ver` は投稿時刻。`before`(投稿時刻, キー)が
    /// あれば、それより古いものから返す(ページング)。知らないノードはエラーを返す。
    ListRecent { before: Option<(u64, Vec<u8>)> },
    /// 「みんなの投稿」のうち、本文に `query` を含むもの(ハッシュタグ・語句の検索)。
    /// 応答は `ListRecent` と同じ。
    SearchRecent {
        query: String,
        before: Option<(u64, Vec<u8>)>,
    },
    /// 投稿への反応の数(このノードが署名を確かめた反応から数えたもの)。
    /// 応答は `Keys` で、`ver` は `kamelio_delivery::reactions::pack` した数。
    ReactionCounts { keys: Vec<Vec<u8>> },
    /// 公開オブジェクトの一括取得(タイムライン同期・添付の断片取得用)。
    ///
    /// 1 件ずつの `GetObject` では投稿 1 件ごとに 1 往復かかり、ブラウザ版
    /// (全ての往復がシリアルな HTTP)では新着確認だけで数十往復が直列に並ぶ。
    /// 応答は `Objects` で、在ったものだけが(要求の順で)返る。ノード側の
    /// 応答バジェット(`MAX_BATCH_OBJECT_BYTES`)を超えた分は省略される —
    /// 無いのと同じ扱いで次のノードを当たるか取り直すこと。キー数は
    /// `MAX_BATCH_KEYS` まで。知らないノードはエラー(`malformed-request`)を
    /// 返すので、呼び出し側は 1 件ずつの取得に落とす。
    GetObjects { kind: u64, keys: Vec<Vec<u8>> },
    /// キーのプレフィックス列挙の一括版(複数の端末・著者をまたいだ同期用)。
    ///
    /// `items` は (プレフィックス, 開始キー) のペアで、応答は `MultiKeys`
    /// (要求と同じ順の配列の配列)。プレフィックス数は `MAX_MULTI_PREFIXES`
    /// まで。各プレフィックスは `MAX_MULTI_PER_PREFIX` 件まで返り、ちょうど
    /// その件数に達したプレフィックスは続きがあるかもしれない — 開始キーを
    /// 進めて取り直すこと。知らないノードはエラーを返す。
    ListObjectsMulti {
        kind: u64,
        items: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    },
}

/// `GetObjects` 1 回に載せられるキー数の上限。
pub const MAX_BATCH_KEYS: usize = 128;
/// バッチ応答に含めるオブジェクト本文の総バイト数の上限(ノード側)。
/// フレーム上限(2 MiB)にキー・版・CBOR の頭を足しても収まる量。
pub const MAX_BATCH_OBJECT_BYTES: usize = 1536 * 1024;
/// `ListObjectsMulti` 1 回に載せられるプレフィックス数の上限。
pub const MAX_MULTI_PREFIXES: usize = 64;
/// `ListObjectsMulti` でプレフィックスごとに返るキー数の上限。
/// これだけ返ったプレフィックスは続きがあるかもしれない(開始キーを進めて取り直す)。
/// 応答全体は MAX_MULTI_PREFIXES × この件数までに抑えられる(総量の上限が先に
/// 効くことはなく、打ち切りの検査は「ちょうどこの件数返ったか」だけでよい)。
pub const MAX_MULTI_PER_PREFIX: usize = 64;

impl Drop for Request {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Request::Register {
            read, ack, delete, ..
        } = self
        {
            read.zeroize();
            ack.zeroize();
            delete.zeroize();
        }
    }
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Request::Challenge => f.write_str("Request::Challenge"),
            Request::Register {
                mailbox_id,
                overwrite_proof,
                ..
            } => f
                .debug_struct("Request::Register")
                .field("mailbox_id", mailbox_id)
                .field("caps", &"[redacted]")
                .field("has_overwrite_proof", &overwrite_proof.is_some())
                .finish(),
            Request::Deposit {
                mailbox_id,
                blob,
                expires_at,
            } => f
                .debug_struct("Request::Deposit")
                .field("mailbox_id", mailbox_id)
                .field("blob_len", &blob.len())
                .field("expires_at", expires_at)
                .finish(),
            Request::Fetch {
                mailbox_id, expiry, ..
            } => f
                .debug_struct("Request::Fetch")
                .field("mailbox_id", mailbox_id)
                .field("expiry", expiry)
                .finish(),
            Request::Remove {
                op,
                mailbox_id,
                ids,
                expiry,
                ..
            } => f
                .debug_struct("Request::Remove")
                .field("op", op)
                .field("mailbox_id", mailbox_id)
                .field("ids_len", &ids.len())
                .field("expiry", expiry)
                .finish(),
            Request::PutObject {
                kind,
                key,
                version,
                object,
                expires_at,
            } => f
                .debug_struct("Request::PutObject")
                .field("kind", kind)
                .field("key", key)
                .field("version", version)
                .field("object_len", &object.len())
                .field("expires_at", expires_at)
                .finish(),
            Request::GetObject { kind, key } => f
                .debug_struct("Request::GetObject")
                .field("kind", kind)
                .field("key", key)
                .finish(),
            Request::ListObjects { kind, prefix, start } => f
                .debug_struct("Request::ListObjects")
                .field("kind", kind)
                .field("prefix", prefix)
                .field("start", start)
                .finish(),
            Request::AnnounceNodes { addrs } => f
                .debug_struct("Request::AnnounceNodes")
                .field("count", &addrs.len())
                .finish(),
            Request::ListNodes => f.write_str("Request::ListNodes"),
            Request::ListRecent { before } => f
                .debug_struct("Request::ListRecent")
                .field("before", before)
                .finish(),
            Request::SearchRecent { query, before } => f
                .debug_struct("Request::SearchRecent")
                .field("query", query)
                .field("before", before)
                .finish(),
            Request::ReactionCounts { keys } => f
                .debug_struct("Request::ReactionCounts")
                .field("count", &keys.len())
                .finish(),
            Request::GetObjects { kind, keys } => f
                .debug_struct("Request::GetObjects")
                .field("kind", kind)
                .field("count", &keys.len())
                .finish(),
            Request::ListObjectsMulti { kind, items } => f
                .debug_struct("Request::ListObjectsMulti")
                .field("kind", kind)
                .field("count", &items.len())
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RemoveOp {
    Ack,
    Delete,
}

/// レスポンス。
#[derive(Debug, Clone, PartialEq)]
pub enum Response {
    Challenge {
        challenge: [u8; 32],
        expiry: u64,
    },
    Ok,
    Deposited {
        id: [u8; 32],
    },
    Envelopes {
        envs: Vec<(Vec<u8>, Vec<u8>)>, // (id, blob)
    },
    Removed {
        count: u64,
    },
    /// オブジェクト取得成功。
    Object {
        version: u64,
        object: Vec<u8>,
    },
    /// オブジェクトが存在しない。
    NotFound,
    /// 列挙結果。(key, version) のペア。キーは昇順。
    Keys { keys: Vec<(Vec<u8>, u64)> },
    /// ノードアドレスの一覧。
    Nodes { addrs: Vec<String> },
    /// 一括取得の結果。(key, version, object)。在ったものだけ、要求の順。
    Objects {
        items: Vec<(Vec<u8>, u64, Vec<u8>)>,
    },
    /// 一括列挙の結果。要求の `items` と同じ順で、要素ごとに `Keys` と同じ形。
    MultiKeys {
        results: Vec<Vec<(Vec<u8>, u64)>>,
    },
    Error(String),
}

fn err() -> CoreError {
    CoreError::MalformedObject("wire protocol")
}

fn b32(v: &Value, key: &str) -> CoreResult<[u8; 32]> {
    let x = v.get_bytes(key).ok_or_else(err)?;
    if x.len() != 32 {
        return Err(err());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(x);
    Ok(out)
}

impl Request {
    pub fn encode(&self) -> CoreResult<zeroize::Zeroizing<Vec<u8>>> {
        let v = match self {
            Request::Challenge => Value::map(vec![("op", Value::text("challenge"))]),
            Request::Register {
                mailbox_id,
                read,
                ack,
                delete,
                overwrite_proof,
                pow,
            } => {
                let mut entries = vec![
                    ("op", Value::text("register")),
                    ("mbox", Value::bytes(mailbox_id.clone())),
                    ("read", Value::bytes(read.to_vec())),
                    ("ack", Value::bytes(ack.to_vec())),
                    ("delete", Value::bytes(delete.to_vec())),
                ];
                if let Some((ch, exp, proof)) = overwrite_proof {
                    entries.push(("ochallenge", Value::bytes(ch.to_vec())));
                    entries.push(("oexpiry", Value::Uint(*exp)));
                    entries.push(("oproof", Value::bytes(proof.to_vec())));
                }
                if let Some((ch, exp, nonce)) = pow {
                    entries.push(("pchallenge", Value::bytes(ch.to_vec())));
                    entries.push(("pexpiry", Value::Uint(*exp)));
                    entries.push(("pnonce", Value::Uint(*nonce)));
                }
                Value::map(entries)
            }
            Request::Deposit {
                mailbox_id,
                blob,
                expires_at,
            } => Value::map(vec![
                ("op", Value::text("deposit")),
                ("mbox", Value::bytes(mailbox_id.clone())),
                ("blob", Value::bytes(blob.clone())),
                ("expires", Value::Uint(*expires_at)),
            ]),
            Request::Fetch {
                mailbox_id,
                challenge,
                expiry,
                proof,
            } => Value::map(vec![
                ("op", Value::text("fetch")),
                ("mbox", Value::bytes(mailbox_id.clone())),
                ("challenge", Value::bytes(challenge.to_vec())),
                ("expiry", Value::Uint(*expiry)),
                ("proof", Value::bytes(proof.to_vec())),
            ]),
            Request::Remove {
                op,
                mailbox_id,
                ids,
                challenge,
                expiry,
                proof,
            } => Value::map(vec![
                (
                    "op",
                    Value::text(match op {
                        RemoveOp::Ack => "ack",
                        RemoveOp::Delete => "delete",
                    }),
                ),
                ("mbox", Value::bytes(mailbox_id.clone())),
                (
                    "ids",
                    Value::Array(ids.iter().map(|i| Value::bytes(i.to_vec())).collect()),
                ),
                ("challenge", Value::bytes(challenge.to_vec())),
                ("expiry", Value::Uint(*expiry)),
                ("proof", Value::bytes(proof.to_vec())),
            ]),
            Request::PutObject {
                kind,
                key,
                version,
                object,
                expires_at,
            } => Value::map(vec![
                ("op", Value::text("put_object")),
                ("kind", Value::Uint(*kind)),
                ("key", Value::bytes(key.clone())),
                ("version", Value::Uint(*version)),
                ("object", Value::bytes(object.clone())),
                ("expires", Value::Uint(*expires_at)),
            ]),
            Request::GetObject { kind, key } => Value::map(vec![
                ("op", Value::text("get_object")),
                ("kind", Value::Uint(*kind)),
                ("key", Value::bytes(key.clone())),
            ]),
            Request::ListObjects { kind, prefix, start } => {
                let mut entries = vec![
                    ("op", Value::text("list_objects")),
                    ("kind", Value::Uint(*kind)),
                    ("prefix", Value::bytes(prefix.clone())),
                ];
                if let Some(s) = start {
                    entries.push(("start", Value::bytes(s.clone())));
                }
                Value::map(entries)
            }
            Request::AnnounceNodes { addrs } => Value::map(vec![
                ("op", Value::text("announce_nodes")),
                (
                    "addrs",
                    Value::Array(addrs.iter().map(|a| Value::text(a.clone())).collect()),
                ),
            ]),
            Request::ListNodes => Value::map(vec![("op", Value::text("list_nodes"))]),
            Request::ListRecent { before } => {
                let mut entries = vec![("op", Value::text("list_recent"))];
                if let Some((t, k)) = before {
                    entries.push(("bt", Value::Uint(*t)));
                    entries.push(("bk", Value::bytes(k.clone())));
                }
                Value::map(entries)
            }
            Request::SearchRecent { query, before } => {
                let mut entries = vec![("op", Value::text("search_recent")), ("q", Value::text(query.clone()))];
                if let Some((t, k)) = before {
                    entries.push(("bt", Value::Uint(*t)));
                    entries.push(("bk", Value::bytes(k.clone())));
                }
                Value::map(entries)
            }
            Request::ReactionCounts { keys } => Value::map(vec![
                ("op", Value::text("reaction_counts")),
                ("keys", Value::Array(keys.iter().map(|k| Value::bytes(k.clone())).collect())),
            ]),
            Request::GetObjects { kind, keys } => Value::map(vec![
                ("op", Value::text("get_objects")),
                ("kind", Value::Uint(*kind)),
                ("keys", Value::Array(keys.iter().map(|k| Value::bytes(k.clone())).collect())),
            ]),
            Request::ListObjectsMulti { kind, items } => Value::map(vec![
                ("op", Value::text("list_objects_multi")),
                ("kind", Value::Uint(*kind)),
                (
                    "items",
                    Value::Array(
                        items
                            .iter()
                            .map(|(prefix, start)| {
                                let mut entries = vec![
                                    ("prefix", Value::bytes(prefix.clone())),
                                ];
                                if let Some(s) = start {
                                    entries.push(("start", Value::bytes(s.clone())));
                                }
                                Value::map(entries)
                            })
                            .collect(),
                    ),
                ),
            ]),
        };
        let v = zeroize::Zeroizing::new(v);
        Ok(kamelio_cbor::encode_secret(&v)?)
    }

    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        // ネットワーク入力なので未信頼の厳格なノード予算で読む。
        let v = kamelio_cbor::decode_secret_strict_with_limits(
            bytes,
            kamelio_cbor::DEFAULT_MAX_SIZE,
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        let op = v.get_text("op").ok_or_else(err)?;
        let mbox = v.get_bytes("mbox").map(|b| b.to_vec());
        match op {
            "challenge" => Ok(Request::Challenge),
            "register" => {
                let overwrite_proof = match (
                    v.get_bytes("ochallenge"),
                    v.get_uint("oexpiry"),
                    v.get_bytes("oproof"),
                ) {
                    (Some(ch), Some(exp), Some(pr)) => {
                        if ch.len() != 32 || pr.len() != HMAC_LEN {
                            return Err(err());
                        }
                        let mut ch_a = [0u8; 32];
                        ch_a.copy_from_slice(ch);
                        let mut pr_a = [0u8; HMAC_LEN];
                        pr_a.copy_from_slice(pr);
                        Some((ch_a, exp, pr_a))
                    }
                    (None, None, None) => None,
                    // 一部だけ存在するのは形式不正。
                    _ => return Err(err()),
                };
                let pow = match (v.get_bytes("pchallenge"), v.get_uint("pexpiry"), v.get_uint("pnonce")) {
                    (Some(ch), Some(exp), Some(nonce)) => {
                        Some((<[u8; 32]>::try_from(ch).map_err(|_| err())?, exp, nonce))
                    }
                    (None, None, None) => None,
                    _ => return Err(err()),
                };
                Ok(Request::Register {
                    mailbox_id: mbox.ok_or_else(err)?,
                    read: b32(&v, "read")?,
                    ack: b32(&v, "ack")?,
                    delete: b32(&v, "delete")?,
                    overwrite_proof,
                    pow,
                })
            }
            "deposit" => Ok(Request::Deposit {
                mailbox_id: mbox.ok_or_else(err)?,
                blob: v.get_bytes("blob").ok_or_else(err)?.to_vec(),
                expires_at: v.get_uint("expires").ok_or_else(err)?,
            }),
            "fetch" => Ok(Request::Fetch {
                mailbox_id: mbox.ok_or_else(err)?,
                challenge: b32(&v, "challenge")?,
                expiry: v.get_uint("expiry").ok_or_else(err)?,
                proof: b32(&v, "proof")?,
            }),
            "ack" | "delete" => {
                let ids_arr = v
                    .get("ids")
                    .and_then(|x| x.as_array())
                    .ok_or_else(err)?;
                if ids_arr.len() > kamelio_delivery::node::MAX_IDS_PER_REQUEST {
                    return Err(err());
                }
                let ids = ids_arr
                    .iter()
                    .map(|i| {
                        let b = i.as_bytes().ok_or_else(err)?;
                        if b.len() != 32 {
                            return Err(err());
                        }
                        let mut out = [0u8; 32];
                        out.copy_from_slice(b);
                        Ok(out)
                    })
                    .collect::<CoreResult<Vec<_>>>()?;
                Ok(Request::Remove {
                    op: if op == "ack" { RemoveOp::Ack } else { RemoveOp::Delete },
                    mailbox_id: mbox.ok_or_else(err)?,
                    ids,
                    challenge: b32(&v, "challenge")?,
                    expiry: v.get_uint("expiry").ok_or_else(err)?,
                    proof: b32(&v, "proof")?,
                })
            }
            "put_object" => Ok(Request::PutObject {
                kind: v.get_uint("kind").ok_or_else(err)?,
                key: v.get_bytes("key").ok_or_else(err)?.to_vec(),
                version: v.get_uint("version").ok_or_else(err)?,
                object: v.get_bytes("object").ok_or_else(err)?.to_vec(),
                expires_at: v.get_uint("expires").ok_or_else(err)?,
            }),
            "get_object" => Ok(Request::GetObject {
                kind: v.get_uint("kind").ok_or_else(err)?,
                key: v.get_bytes("key").ok_or_else(err)?.to_vec(),
            }),
            "list_objects" => Ok(Request::ListObjects {
                kind: v.get_uint("kind").ok_or_else(err)?,
                prefix: v.get_bytes("prefix").ok_or_else(err)?.to_vec(),
                start: v.get_bytes("start").map(|s| s.to_vec()),
            }),
            "announce_nodes" => {
                let addrs_arr = v
                    .get("addrs")
                    .and_then(|x| x.as_array())
                    .ok_or_else(err)?;
                if addrs_arr.len() > kamelio_delivery::node::MAX_ANNOUNCE_BATCH {
                    return Err(err());
                }
                let addrs = addrs_arr
                    .iter()
                    .map(|a| a.as_text().map(str::to_owned).ok_or_else(err))
                    .collect::<CoreResult<Vec<_>>>()?;
                Ok(Request::AnnounceNodes { addrs })
            }
            "list_nodes" => Ok(Request::ListNodes),
            "list_recent" => {
                let before = match (v.get_uint("bt"), v.get_bytes("bk")) {
                    (Some(t), Some(k)) => Some((t, k.to_vec())),
                    (None, None) => None,
                    _ => return Err(err()),
                };
                Ok(Request::ListRecent { before })
            }
            "search_recent" => {
                let before = match (v.get_uint("bt"), v.get_bytes("bk")) {
                    (Some(t), Some(k)) => Some((t, k.to_vec())),
                    (None, None) => None,
                    _ => return Err(err()),
                };
                let query = v.get_text("q").ok_or_else(err)?.to_string();
                Ok(Request::SearchRecent { query, before })
            }
            "reaction_counts" => {
                let keys_arr = v
                    .get("keys")
                    .and_then(|x| x.as_array())
                    .ok_or_else(err)?;
                if keys_arr.len() > kamelio_delivery::reactions::MAX_QUERY_KEYS * 4 {
                    return Err(err());
                }
                let keys = keys_arr
                    .iter()
                    .map(|k| k.as_bytes().map(<[u8]>::to_vec).ok_or_else(err))
                    .collect::<CoreResult<Vec<_>>>()?;
                Ok(Request::ReactionCounts { keys })
            }
            "get_objects" => {
                let keys_arr = v
                    .get("keys")
                    .and_then(|x| x.as_array())
                    .ok_or_else(err)?;
                if keys_arr.len() > MAX_BATCH_KEYS {
                    return Err(err());
                }
                let keys = keys_arr
                    .iter()
                    .map(|k| k.as_bytes().map(<[u8]>::to_vec).ok_or_else(err))
                    .collect::<CoreResult<Vec<_>>>()?;
                Ok(Request::GetObjects {
                    kind: v.get_uint("kind").ok_or_else(err)?,
                    keys,
                })
            }
            "list_objects_multi" => {
                let items_arr = v
                    .get("items")
                    .and_then(|x| x.as_array())
                    .ok_or_else(err)?;
                if items_arr.len() > MAX_MULTI_PREFIXES {
                    return Err(err());
                }
                let items = items_arr
                    .iter()
                    .map(|item| {
                        let prefix = item.get_bytes("prefix").ok_or_else(err)?.to_vec();
                        let start = item.get_bytes("start").map(|s| s.to_vec());
                        Ok((prefix, start))
                    })
                    .collect::<CoreResult<Vec<_>>>()?;
                Ok(Request::ListObjectsMulti {
                    kind: v.get_uint("kind").ok_or_else(err)?,
                    items,
                })
            }
            _ => Err(err()),
        }
    }
}

impl Response {
    pub fn encode(&self) -> CoreResult<zeroize::Zeroizing<Vec<u8>>> {
        let v = match self {
            Response::Challenge { challenge, expiry } => Value::map(vec![
                ("ok", Value::Uint(1)),
                ("challenge", Value::bytes(challenge.to_vec())),
                ("expiry", Value::Uint(*expiry)),
            ]),
            Response::Ok => Value::map(vec![("ok", Value::Uint(1))]),
            Response::Deposited { id } => Value::map(vec![
                ("ok", Value::Uint(1)),
                ("id", Value::bytes(id.to_vec())),
            ]),
            Response::Envelopes { envs } => Value::map(vec![
                ("ok", Value::Uint(1)),
                (
                    "envs",
                    Value::Array(
                        envs.iter()
                            .map(|(id, blob)| {
                                Value::map(vec![
                                    ("id", Value::bytes(id.clone())),
                                    ("blob", Value::bytes(blob.clone())),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
            Response::Removed { count } => Value::map(vec![
                ("ok", Value::Uint(1)),
                ("removed", Value::Uint(*count)),
            ]),
            Response::Object { version, object } => Value::map(vec![
                ("ok", Value::Uint(1)),
                ("oversion", Value::Uint(*version)),
                ("object", Value::bytes(object.clone())),
            ]),
            Response::NotFound => Value::map(vec![
                ("ok", Value::Uint(1)),
                ("notfound", Value::Uint(1)),
            ]),
            Response::Keys { keys } => Value::map(vec![
                ("ok", Value::Uint(1)),
                (
                    "keys",
                    Value::Array(
                        keys.iter()
                            .map(|(k, ver)| {
                                Value::map(vec![
                                    ("key", Value::bytes(k.clone())),
                                    ("ver", Value::Uint(*ver)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
            Response::Nodes { addrs } => Value::map(vec![
                ("ok", Value::Uint(1)),
                (
                    "addrs",
                    Value::Array(addrs.iter().map(|a| Value::text(a.clone())).collect()),
                ),
            ]),
            Response::Objects { items } => Value::map(vec![
                ("ok", Value::Uint(1)),
                (
                    "items",
                    Value::Array(
                        items
                            .iter()
                            .map(|(k, ver, obj)| {
                                Value::map(vec![
                                    ("key", Value::bytes(k.clone())),
                                    ("ver", Value::Uint(*ver)),
                                    ("object", Value::bytes(obj.clone())),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
            Response::MultiKeys { results } => Value::map(vec![
                ("ok", Value::Uint(1)),
                (
                    "multi",
                    Value::Array(
                        results
                            .iter()
                            .map(|keys| {
                                Value::Array(
                                    keys.iter()
                                        .map(|(k, ver)| {
                                            Value::map(vec![
                                                ("key", Value::bytes(k.clone())),
                                                ("ver", Value::Uint(*ver)),
                                            ])
                                        })
                                        .collect(),
                                )
                            })
                            .collect(),
                    ),
                ),
            ]),
            Response::Error(e) => Value::map(vec![
                ("ok", Value::Uint(0)),
                ("err", Value::text(e.clone())),
            ]),
        };
        let v = zeroize::Zeroizing::new(v);
        Ok(kamelio_cbor::encode_secret(&v)?)
    }

    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        // ネットワーク入力なので未信頼の厳格なノード予算で読む。
        let v = kamelio_cbor::decode_secret_strict_with_limits(
            bytes,
            kamelio_cbor::DEFAULT_MAX_SIZE,
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        if v.get_uint("ok") != Some(1) {
            return Ok(Response::Error(
                v.get_text("err").unwrap_or("unknown").to_string(),
            ));
        }
        if let (Some(ch), Some(exp)) = (v.get_bytes("challenge"), v.get_uint("expiry")) {
            if ch.len() == 32 {
                let mut c = [0u8; 32];
                c.copy_from_slice(ch);
                return Ok(Response::Challenge {
                    challenge: c,
                    expiry: exp,
                });
            }
        }
        if let Some(id) = v.get_bytes("id") {
            if v.get("envs").is_none() && id.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(id);
                return Ok(Response::Deposited { id: out });
            }
        }
        if let Some(envs) = v.get("envs").and_then(|x| x.as_array()) {
            if envs.len() > kamelio_delivery::node::MAX_ENVELOPES_PER_MAILBOX {
                return Err(err());
            }
            let mut out = Vec::new();
            for e in envs {
                out.push((
                    e.get_bytes("id").ok_or_else(err)?.to_vec(),
                    e.get_bytes("blob").ok_or_else(err)?.to_vec(),
                ));
            }
            return Ok(Response::Envelopes { envs: out });
        }
        if let Some(count) = v.get_uint("removed") {
            return Ok(Response::Removed { count });
        }
        if v.get_uint("notfound") == Some(1) {
            return Ok(Response::NotFound);
        }
        if let Some(object) = v.get_bytes("object") {
            return Ok(Response::Object {
                version: v.get_uint("oversion").ok_or_else(err)?,
                object: object.to_vec(),
            });
        }
        if let Some(keys) = v.get("keys").and_then(|x| x.as_array()) {
            if keys.len() > 4096 {
                return Err(err());
            }
            let mut out = Vec::new();
            for item in keys {
                out.push((
                    item.get_bytes("key").ok_or_else(err)?.to_vec(),
                    item.get_uint("ver").ok_or_else(err)?,
                ));
            }
            return Ok(Response::Keys { keys: out });
        }
        if let Some(addrs) = v.get("addrs").and_then(|x| x.as_array()) {
            if addrs.len() > 2048 {
                return Err(err());
            }
            let mut out = Vec::new();
            for a in addrs {
                out.push(a.as_text().ok_or_else(err)?.to_owned());
            }
            return Ok(Response::Nodes { addrs: out });
        }
        if let Some(items) = v.get("items").and_then(|x| x.as_array()) {
            if items.len() > MAX_BATCH_KEYS {
                return Err(err());
            }
            let mut out = Vec::new();
            for item in items {
                out.push((
                    item.get_bytes("key").ok_or_else(err)?.to_vec(),
                    item.get_uint("ver").ok_or_else(err)?,
                    item.get_bytes("object").ok_or_else(err)?.to_vec(),
                ));
            }
            return Ok(Response::Objects { items: out });
        }
        if let Some(multi) = v.get("multi").and_then(|x| x.as_array()) {
            if multi.len() > MAX_MULTI_PREFIXES {
                return Err(err());
            }
            let mut results = Vec::new();
            for keys in multi {
                let arr = keys.as_array().ok_or_else(err)?;
                if arr.len() > MAX_MULTI_PER_PREFIX {
                    return Err(err());
                }
                let mut out = Vec::new();
                for item in arr {
                    out.push((
                        item.get_bytes("key").ok_or_else(err)?.to_vec(),
                        item.get_uint("ver").ok_or_else(err)?,
                    ));
                }
                results.push(out);
            }
            return Ok(Response::MultiKeys { results });
        }
        Ok(Response::Ok)
    }
}

/// id として使うハッシュ(エンベロープ識別子の計算に共用)。
pub fn envelope_id(blob: &[u8]) -> [u8; 32] {
    sha256(blob)
}

#[cfg(test)]
mod tests {
    #[test]
    fn node_exchange_roundtrip() {
        // 告知リクエスト
        let req = Request::AnnounceNodes {
            addrs: vec!["node1.example.com:9000".to_string(), "abc.onion:9393".to_string()],
        };
        let enc = req.encode().unwrap();
        let decoded = Request::decode(&enc).unwrap();
        // Request は Drop を実装するのでムーブを避けて参照で照合する。
        match &decoded {
            Request::AnnounceNodes { addrs } => {
                assert_eq!(addrs, &vec!["node1.example.com:9000".to_string(), "abc.onion:9393".to_string()])
            }
            _ => panic!("wrong variant"),
        }
        // 一覧要求
        let enc = Request::ListNodes.encode().unwrap();
        assert!(matches!(Request::decode(&enc).unwrap(), Request::ListNodes));
        // 応答
        let resp = Response::Nodes {
            addrs: vec!["[::1]:9393".to_string()],
        };
        let enc = resp.encode().unwrap();
        match Response::decode(&enc).unwrap() {
            Response::Nodes { addrs } => assert_eq!(addrs, vec!["[::1]:9393"]),
            _ => panic!("wrong variant"),
        }
    }

    use super::*;

    #[test]
    fn request_roundtrip() {
        let reqs = vec![
            Request::Challenge,
            Request::Register {
                mailbox_id: b"m".to_vec(),
                read: [1; 32],
                ack: [2; 32],
                delete: [3; 32],
                overwrite_proof: None,
                pow: Some(([5; 32], 77, 12345)),
            },
            Request::Register {
                mailbox_id: b"m".to_vec(),
                read: [1; 32],
                ack: [2; 32],
                delete: [3; 32],
                overwrite_proof: Some(([9; 32], 100, [8; 32])),
                pow: None,
            },
            Request::Deposit {
                mailbox_id: b"m".to_vec(),
                blob: b"blob".to_vec(),
                expires_at: 999,
            },
            Request::Fetch {
                mailbox_id: b"m".to_vec(),
                challenge: [4; 32],
                expiry: 100,
                proof: [5; 32],
            },
            Request::Remove {
                op: RemoveOp::Ack,
                mailbox_id: b"m".to_vec(),
                ids: vec![[6; 32]],
                challenge: [4; 32],
                expiry: 100,
                proof: [5; 32],
            },
            Request::PutObject {
                kind: objkind::PROFILE,
                key: b"account".to_vec(),
                version: 3,
                object: b"signed-object".to_vec(),
                expires_at: 1000,
            },
            Request::GetObject {
                kind: objkind::PROFILE,
                key: b"account".to_vec(),
            },
            Request::ListObjects {
                kind: objkind::POST,
                prefix: b"author".to_vec(),
                start: None,
            },
            Request::ListObjects {
                kind: objkind::POST,
                prefix: b"author".to_vec(),
                start: Some(b"author-5".to_vec()),
            },
            Request::ListRecent { before: None },
            Request::ListRecent {
                before: Some((123, b"key".to_vec())),
            },
            Request::SearchRecent {
                query: "#タグ".into(),
                before: None,
            },
            Request::SearchRecent {
                query: "word".into(),
                before: Some((456, b"key2".to_vec())),
            },
            Request::ReactionCounts { keys: vec![] },
            Request::ReactionCounts {
                keys: vec![b"k1".to_vec(), b"k2".to_vec()],
            },
            Request::GetObjects {
                kind: objkind::POST,
                keys: vec![],
            },
            Request::GetObjects {
                kind: objkind::ATTACHMENT,
                keys: vec![b"hash1".to_vec(), b"hash2".to_vec()],
            },
            Request::ListObjectsMulti {
                kind: objkind::POST,
                items: vec![],
            },
            Request::ListObjectsMulti {
                kind: objkind::POST,
                items: vec![
                    (b"author-a".to_vec(), None),
                    (b"author-b".to_vec(), Some(b"author-b-key".to_vec())),
                ],
            },
        ];
        for r in reqs {
            let decoded = Request::decode(&r.encode().unwrap()).unwrap();
            assert_eq!(decoded, r);
        }
    }

    #[test]
    fn mailbox_id_unguessable_and_separated() {
        let master = [7u8; 32];
        let a = mailbox_id_for(&master, b"node-a");
        let b = mailbox_id_for(&master, b"node-b");
        // 預け先ごとに分離(§7.2)。
        assert_ne!(a, b);
        let other = mailbox_id_for(&[8u8; 32], b"node-a");
        assert_ne!(a, other);
    }

    #[test]
    fn post_key_ordering() {
        // 固定幅 BE 連番なので、キーのバイト順 = 連番順(§19 の列挙設計)。
        let a = post_key(&[1; 32], &[2; 16], 1);
        let b = post_key(&[1; 32], &[2; 16], 2);
        let c = post_key(&[1; 32], &[2; 16], 256);
        assert!(a < b && b < c);
        assert_eq!(a.len(), 56);
        assert_eq!(bundle_key(&[1; 32], &[2; 16]).len(), 48);
    }

    #[test]
    fn response_roundtrip() {
        let resps = vec![
            Response::Challenge { challenge: [1; 32], expiry: 42 },
            Response::Ok,
            Response::Deposited { id: [2; 32] },
            Response::Envelopes { envs: vec![(vec![1], vec![2])] },
            Response::Removed { count: 3 },
            Response::Object { version: 2, object: b"obj".to_vec() },
            Response::NotFound,
            Response::Keys { keys: vec![(b"k1".to_vec(), 1), (b"k2".to_vec(), 5)] },
            Response::Objects { items: vec![] },
            Response::Objects {
                items: vec![
                    (b"k1".to_vec(), 1, b"object-1".to_vec()),
                    (b"k2".to_vec(), 7, b"object-2".to_vec()),
                ],
            },
            Response::MultiKeys { results: vec![] },
            Response::MultiKeys {
                results: vec![
                    vec![(b"k1".to_vec(), 1)],
                    vec![],
                    vec![(b"k2".to_vec(), 3), (b"k3".to_vec(), 4)],
                ],
            },
            Response::Error("proof-invalid".into()),
        ];
        for r in resps {
            let decoded = Response::decode(&r.encode().unwrap()).unwrap();
            assert_eq!(decoded, r);
        }
    }

    #[test]
    fn request_and_response_decode_use_strict_network_node_budget() {
        use kamelio_cbor::Value;
        // 未知フィールドでも巨大な平坦配列で Value ツリーを増幅させられない
        // (予算がなければ未知フィールドは読み飛ばされて ListNodes/Ok になる)。
        let huge = Value::Array(vec![Value::Uint(0); 200_000]);
        let req = Value::map(vec![
            ("op", Value::text("list_nodes")),
            ("junk", huge.clone()),
        ]);
        let bytes = kamelio_cbor::encode(&req).unwrap();
        assert!(bytes.len() < MAX_FRAME_LEN as usize);
        assert!(Request::decode(&bytes).is_err());
        let resp = Value::map(vec![("ok", Value::Uint(1)), ("junk", huge)]);
        let bytes = kamelio_cbor::encode(&resp).unwrap();
        assert!(bytes.len() < MAX_FRAME_LEN as usize);
        assert!(Response::decode(&bytes).is_err());
    }
}
