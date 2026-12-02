// kamelio メッセージングエンジン: ノード接続・ピア発見・DM 送受信・投稿。
//
// 永続化規律(§15.7)の実装が核心:
// - 送信: 全宛先への暗号化 → export+Vault 永続化 → 預け入れ、の順序を守る
// - 受信: 取得(ack しない) → 復号・記録 → Vault 永続化 → ack、の順序を守る
//   (先に ack するとクラッシュ時にメッセージが永久に失われる)
//
// アプリデータ(ノード設定・連絡先・メッセージ履歴)はクライアントの
// スナップショットと一緒に Vault へ暗号化して保存する(§24)。

use kamelio_client::{Client, PeerDevice};
use kamelio_core::hybrid::HybridVerifyingKey;
use kamelio_crypto::x25519::X25519PublicKey;
use kamelio_core::keys::AccountId;
use kamelio_core::mailbox::{self, MailboxOp};
use kamelio_core::objects::Destination;
use kamelio_net::protocol::mailbox_id_for;
use kamelio_net::{BoxedNodeClient, NodeClient};
use kamelio_tor::addr::NodeAddr;
use kamelio_tor::mode::CommMode;
use kamelio_tor::policy::{CommPolicy, Decision};
use serde::Serialize;

use crate::{now, persist_vault, AppState};

// ---------------------------------------------------------------------------
// アプリデータ(Vault 内永続化)
// ---------------------------------------------------------------------------

/// 連絡先の端末情報。検証鍵は受信メッセージの帰属判定に使う。
#[derive(Clone)]
pub struct ContactDevice {
    pub device_id_hex: String,
    pub vk_hex: String,
}

#[derive(Clone)]
pub struct Contact {
    pub account_hex: String,
    pub display_name: String,
    pub devices: Vec<ContactDevice>,
}

#[derive(Clone)]
pub struct StoredMessage {
    pub id: String,
    pub peer_hex: String,
    pub from_me: bool,
    pub body: String,
    pub at: u64,
}

#[derive(Clone)]
pub struct StoredGroupMessage {
    pub id: String,
    pub group_hex: String,
    pub sender_hex: String,
    pub body: String,
    pub at: u64,
}

/// Vault にクライアント状態と一緒に保存するアプリ側データ。
/// 容量は利用者の操作でしか増えないが、上限を設けてスナップショットが
/// Vault 上限(16 MiB)を超えないようにする。
pub struct AppData {
    pub nodes: Vec<String>,
    pub contacts: Vec<Contact>,
    pub messages: Vec<StoredMessage>,
    /// 通信モード(§5)。既定は standard。
    pub comm_mode: CommMode,
    /// 端末リストの公開版(単調増加)。ノードは同版の再公開を拒否するため、
    /// 公開のたびに進める。ローカルで管理し、ノードの巻き戻しに騙されない。
    pub device_list_version: u64,
    /// プレキーバンドルの公開 epoch(同じく単調増加が必要)。
    pub bundle_epoch: u64,
    /// ピア交換で自動発見したノード(到達確認済みのものだけ)。
    /// 手動設定 nodes とは別に保持し、UI で区別できるようにする。
    pub discovered_nodes: Vec<String>,
    /// このアプリをノードとして公開するか(オニオンサービス)。
    pub node_hosting: bool,
    /// 最後に公開した表示名・自己紹介(自動再公開に使う)。空なら未公開。
    pub profile_name: String,
    pub profile_bio: String,
    /// 識別情報(ルート鍵・端末リスト・プロフィール・バンドル)を最後に公開した時刻。
    pub last_identity_publish: u64,
    /// 自分の投稿の期限を最後に延長した時刻。
    pub last_post_refresh: u64,
    /// 表示名の取り戻し(自動再公開導入前に公開したアカウント向け)を確認済み。
    pub profile_lookup_done: bool,
    /// 自動再公開を最後に試みた時刻(保存しない。アカウントごとの再試行間隔)。
    pub last_republish_attempt: u64,
    /// 公開情報が期限切れで、自動では出し直せない(利用者の再公開が必要)。
    pub needs_manual_publish: bool,
    /// 投稿の期限延長の続きの位置(この連番以下が未処理。0 = 最新から)。
    pub post_refresh_cursor: u64,
    /// グループメッセージの履歴(復号済み)。
    pub group_messages: Vec<StoredGroupMessage>,
    /// 招待を受けたが、自分のシード配布がまだのグループ(hex)。
    /// メンバーは各自のシードを配布しないと他メンバーに検証してもらえない。
    pub pending_seed_groups: Vec<String>,
}

impl AppData {
    pub fn new() -> Self {
        AppData {
            nodes: Vec::new(),
            contacts: Vec::new(),
            messages: Vec::new(),
            comm_mode: CommMode::Standard,
            device_list_version: 0,
            bundle_epoch: 0,
            discovered_nodes: Vec::new(),
            node_hosting: false,
            profile_name: String::new(),
            profile_bio: String::new(),
            last_identity_publish: 0,
            last_post_refresh: 0,
            profile_lookup_done: false,
            last_republish_attempt: 0,
            needs_manual_publish: false,
            post_refresh_cursor: 0,
            group_messages: Vec::new(),
            pending_seed_groups: Vec::new(),
        }
    }
}

/// 自動発見ノードの保持上限。
const MAX_DISCOVERED: usize = 32;
/// 保存する表示名・自己紹介の上限(文字数)。
const MAX_PROFILE_CHARS: usize = 1024;

/// ノードアドレスの形式検査(kamelio-delivery::valid_node_addr と同じ規則)。
/// 到達性は別途プローブで確認する。
fn valid_node_addr(addr: &str) -> bool {
    if addr.len() < 5 || addr.len() > 320 {
        return false;
    }
    if addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let (_, port) = match addr.rsplit_once(':') {
        Some(x) => x,
        None => return false,
    };
    if port.parse::<u16>().is_err() {
        return false;
    }
    !addr.split(':').next().unwrap_or("").is_empty()
}

/// このアプリがホストしているノードのアドレスを記録するファイル(Vault と同じ
/// ディレクトリ。ホスティングはマシン単位の属性なので、アカウントをまたいで共有)。
/// onion アドレスは arti キーストアの鍵から決まり再起動後も変わらないので、
/// 記録しておけばサービスの起動前(Tor のブートストラップ中)でも除外できる。
/// 中身は公開アドレスで秘密ではない(鍵自体は既に同じマシンのキーストアにある)。
const OWN_NODE_FILE: &str = "own-node.txt";

/// 自分がホストしている(または過去にホストした)ノードのアドレス一覧。
fn own_node_addrs(state: &AppState) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Ok(h) = state.hosting_onion.lock() {
        if let Some(a) = h.as_ref() {
            out.push(a.clone());
        }
    }
    if let Ok(body) = std::fs::read_to_string(state.vault_dir.join(OWN_NODE_FILE)) {
        for l in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if !is_own_node(l, &out) {
                out.push(l.to_owned());
            }
        }
    }
    out
}

fn is_own_node(addr: &str, own: &[String]) -> bool {
    own.iter().any(|o| o.eq_ignore_ascii_case(addr.trim()))
}

/// 自分のノードのアドレスを記録し、現在のアカウントの発見済み一覧から取り除く。
fn remember_own_node(state: &AppState, addr: &str) {
    let path = state.vault_dir.join(OWN_NODE_FILE);
    let mut known: Vec<String> = std::fs::read_to_string(&path)
        .map(|b| b.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect())
        .unwrap_or_default();
    if !is_own_node(addr, &known) {
        known.push(addr.to_owned());
        // 失敗しても動作には影響しない(実行中は hosting_onion で除外される)。
        let _ = std::fs::write(&path, known.join("\n") + "\n");
    }
    let own = vec![addr.to_owned()];
    let changed = with_app_data(state, |d| {
        let before = d.discovered_nodes.len();
        d.discovered_nodes.retain(|a| !is_own_node(a, &own));
        d.discovered_nodes.len() != before
    });
    if let Ok(true) = changed {
        let _ = crate::persist_vault(state);
    }
}

/// 手動 + 自動発見の実効ノード一覧(重複なし、上限つき)。
///
/// 巡回は逐次接続なので、アクティブに使う数は現実的な上限に絞る。
/// 手動設定を優先し、発見分はその後ろに並ぶ(発見リスト自体は
/// 予備として多めに保持する)。
const MAX_EFFECTIVE: usize = 16;
///
/// `own` はこのアプリ自身がホストしているノードのアドレス(`own_node_addrs`)。
/// 自分のノードは手動設定・発見のどちらから来ても除外する。配送先に入ると
/// 公開プロフィールに「このアカウントの配送先 = このオニオンノード」と載り、
/// 分離回路での告知が無意味になる(ノードの稼働時間 = アプリの起動時間 =
/// 利用者のオンライン時間が、アカウント ID を知る誰からでも観測できる)。
fn effective_nodes(d: &AppData, own: &[String]) -> Vec<String> {
    // 優先順位: 手動設定 → 公式シード → 自動発見。
    // 手動は利用者の明示的な選択なので最優先。公式は運用の保守する
    // 既知良好なノード、発見は到達確認済みだが無印のピア。
    let mut out: Vec<String> = Vec::new();
    for a in d
        .nodes
        .iter()
        .chain(builtin_seeds().iter())
        .chain(d.discovered_nodes.iter())
    {
        if !out.contains(a) && !is_own_node(a, own) {
            out.push(a.clone());
        }
    }
    out.truncate(MAX_EFFECTIVE);
    out
}

/// メッセージ履歴の上限(全体)。古いものから落とす。
const MAX_MESSAGES: usize = 2000;

/// fetch_post_objects の返り値型(キー, バージョン, オブジェクト)。
type PostObjects = Vec<(Vec<u8>, u64, Vec<u8>)>;
const MAX_CONTACTS: usize = 200;
const MAX_NODES: usize = 8;

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()
}

fn hex_to_account(s: &str) -> Option<AccountId> {
    let b = hex_decode(s)?;
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Some(out)
}

// --- AppData の CBOR ---

fn ad_texts(v: &kamelio_cbor::Value, key: &str) -> Vec<String> {
    match v.get(key) {
        Some(kamelio_cbor::Value::Array(items)) => items
            .iter()
            .filter_map(|i| i.as_text().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

pub fn app_data_to_cbor(d: &AppData) -> Vec<u8> {
    use kamelio_cbor::Value;
    let nodes = Value::Array(d.nodes.iter().map(|n| Value::text(n.clone())).collect());
    let contacts = Value::Array(
        d.contacts
            .iter()
            .map(|c| {
                Value::map(vec![
                    ("account", Value::text(c.account_hex.clone())),
                    ("name", Value::text(c.display_name.clone())),
                    (
                        "devices",
                        Value::Array(
                            c.devices
                                .iter()
                                .map(|dev| {
                                    Value::map(vec![
                                        ("id", Value::text(dev.device_id_hex.clone())),
                                        ("vk", Value::text(dev.vk_hex.clone())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect(),
    );
    let messages = Value::Array(
        d.messages
            .iter()
            .map(|m| {
                Value::map(vec![
                    ("id", Value::text(m.id.clone())),
                    ("peer", Value::text(m.peer_hex.clone())),
                    ("me", Value::Uint(m.from_me as u64)),
                    ("body", Value::text(m.body.clone())),
                    ("at", Value::Uint(m.at)),
                ])
            })
            .collect(),
    );
    // 自分で構築した値のエンコードは失敗しえないが、パニックは避けて
    // 空バイト列にする(その場合アプリデータが空に戻るだけで、
    // クライアントの暗号状態には影響しない)。
    let mode_text = match d.comm_mode {
        CommMode::Standard => "standard",
        CommMode::Relay => "relay",
        CommMode::Onion => "onion",
        CommMode::Strict => "strict",
    };
    kamelio_cbor::encode(&Value::map(vec![
        ("nodes", nodes),
        (
            "dnodes",
            Value::Array(
                d.discovered_nodes
                    .iter()
                    .map(|n| Value::text(n.clone()))
                    .collect(),
            ),
        ),
        ("contacts", contacts),
        ("messages", messages),
        ("mode", Value::text(mode_text)),
        ("dlver", Value::Uint(d.device_list_version)),
        ("bepoch", Value::Uint(d.bundle_epoch)),
        ("nhost", Value::Uint(d.node_hosting as u64)),
        (
            "gmsgs",
            Value::Array(
                d.group_messages
                    .iter()
                    .map(|m| {
                        Value::map(vec![
                            ("id", Value::text(m.id.clone())),
                            ("group", Value::text(m.group_hex.clone())),
                            ("sender", Value::text(m.sender_hex.clone())),
                            ("body", Value::text(m.body.clone())),
                            ("at", Value::Uint(m.at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "psg",
            Value::Array(
                d.pending_seed_groups
                    .iter()
                    .map(|g| Value::text(g.clone()))
                    .collect(),
            ),
        ),
        ("pname", Value::text(d.profile_name.clone())),
        ("pbio", Value::text(d.profile_bio.clone())),
        ("idpub", Value::Uint(d.last_identity_publish)),
        ("postref", Value::Uint(d.last_post_refresh)),
        ("plk", Value::Uint(d.profile_lookup_done as u64)),
        ("nmp", Value::Uint(d.needs_manual_publish as u64)),
        ("prc", Value::Uint(d.post_refresh_cursor)),
    ]))
    .unwrap_or_default()
}

pub fn app_data_from_cbor(bytes: &[u8]) -> AppData {
    use kamelio_cbor::Value;
    let mut out = AppData::new();
    // アプリデータは自分で書いたものだけが来るが、Vault 復号後とはいえ
    // 不正な内容でパニックしないようすべて寛容に読む。
    let Ok(v) = kamelio_cbor::decode_with_limits(bytes, 4 * 1024 * 1024, 64) else {
        return out;
    };
    out.nodes = ad_texts(&v, "nodes");
    out.nodes.truncate(MAX_NODES);
    out.discovered_nodes = ad_texts(&v, "dnodes");
    out.node_hosting = v.get_uint("nhost").unwrap_or(0) != 0;
    out.pending_seed_groups = ad_texts(&v, "psg");
    if let Some(kamelio_cbor::Value::Array(items)) = v.get("gmsgs") {
        for i in items {
            let (Some(id), Some(group), Some(sender), Some(body)) = (
                i.get("id").and_then(|x| x.as_text()),
                i.get("group").and_then(|x| x.as_text()),
                i.get("sender").and_then(|x| x.as_text()),
                i.get("body").and_then(|x| x.as_text()),
            ) else {
                continue;
            };
            out.group_messages.push(StoredGroupMessage {
                id: id.to_string(),
                group_hex: group.to_string(),
                sender_hex: sender.to_string(),
                body: body.to_string(),
                at: i.get_uint("at").unwrap_or(0),
            });
        }
    }
    out.profile_name = v.get_text("pname").unwrap_or("").chars().take(MAX_PROFILE_CHARS).collect();
    out.profile_bio = v.get_text("pbio").unwrap_or("").chars().take(MAX_PROFILE_CHARS).collect();
    out.last_identity_publish = v.get_uint("idpub").unwrap_or(0);
    out.last_post_refresh = v.get_uint("postref").unwrap_or(0);
    out.profile_lookup_done = v.get_uint("plk").unwrap_or(0) != 0;
    out.needs_manual_publish = v.get_uint("nmp").unwrap_or(0) != 0;
    out.post_refresh_cursor = v.get_uint("prc").unwrap_or(0);
    // 以前の版が保存した、手元のネットワークを指す発見アドレスも読み込み時に捨てる。
    out.discovered_nodes
        .retain(|a| valid_node_addr(a) && kamelio_delivery::routable_discovered_addr(a));
    out.discovered_nodes.truncate(MAX_DISCOVERED);
    out.device_list_version = v.get_uint("dlver").unwrap_or(0);
    out.bundle_epoch = v.get_uint("bepoch").unwrap_or(0);
    out.comm_mode = match v.get_text("mode") {
        Some("relay") => CommMode::Relay,
        Some("onion") => CommMode::Onion,
        Some("strict") => CommMode::Strict,
        _ => CommMode::Standard,
    };
    if let Some(Value::Array(items)) = v.get("contacts") {
        for c in items.iter().take(MAX_CONTACTS) {
            let account = c.get("account").and_then(|x| x.as_text()).unwrap_or("");
            let name = c.get("name").and_then(|x| x.as_text()).unwrap_or("");
            if hex_to_account(account).is_none() {
                continue;
            }
            let mut devices = Vec::new();
            if let Some(Value::Array(ds)) = c.get("devices") {
                for d in ds {
                    let id = d.get("id").and_then(|x| x.as_text()).unwrap_or("");
                    let vk = d.get("vk").and_then(|x| x.as_text()).unwrap_or("");
                    if !id.is_empty() && !vk.is_empty() {
                        devices.push(ContactDevice {
                            device_id_hex: id.to_string(),
                            vk_hex: vk.to_string(),
                        });
                    }
                }
            }
            out.contacts.push(Contact {
                account_hex: account.to_string(),
                display_name: name.to_string(),
                devices,
            });
        }
    }
    if let Some(Value::Array(items)) = v.get("messages") {
        for m in items {
            let id = m.get("id").and_then(|x| x.as_text()).unwrap_or("");
            let peer = m.get("peer").and_then(|x| x.as_text()).unwrap_or("");
            let body = m.get("body").and_then(|x| x.as_text()).unwrap_or("");
            let from_me = m.get("me").and_then(|x| x.as_uint()) == Some(1);
            let at = m.get("at").and_then(|x| x.as_uint()).unwrap_or(0);
            if !id.is_empty() && hex_to_account(peer).is_some() {
                out.messages.push(StoredMessage {
                    id: id.to_string(),
                    peer_hex: peer.to_string(),
                    from_me,
                    body: body.to_string(),
                    at,
                });
            }
        }
    }
    out
}

// --- Vault エンベロープ ---
//
// 形式: CBOR 配列 [1, client_snapshot_bytes, app_data_bytes]。
// 旧形式はクライアントスナップショットのマップが直接入っている。
// トップレベルが配列かマップかで確実に見分けられる。

pub fn wrap_envelope(client_snapshot: &[u8], app_data: &[u8]) -> Vec<u8> {
    use kamelio_cbor::Value;
    kamelio_cbor::encode(&Value::Array(vec![
        Value::Uint(1),
        Value::bytes(client_snapshot.to_vec()),
        Value::bytes(app_data.to_vec()),
    ]))
    .unwrap_or_default()
}

/// エンベロープを開く。戻り値は (client_snapshot, app_data)。
/// 旧形式(クライアントのみ)なら app_data は空。
pub fn unwrap_envelope(payload: &[u8]) -> Result<(Vec<u8>, AppData), String> {
    use kamelio_cbor::Value;
    let v = kamelio_cbor::decode_with_limits(
        payload,
        kamelio_client::snapshot::MAX_SNAPSHOT_LEN,
        kamelio_cbor::DEFAULT_MAX_DEPTH,
    )
    .map_err(|_| "bad vault payload")?;
    if let Value::Array(items) = &v {
        if items.len() == 3 && items[0].as_uint() == Some(1) {
            let client = items[1]
                .as_bytes()
                .ok_or("bad envelope client")?
                .to_vec();
            let app = items[2].as_bytes().ok_or("bad envelope app")?;
            return Ok((client, app_data_from_cbor(app)));
        }
    }
    // 旧形式: payload 全体がクライアントスナップショット。
    // 先頭バイトがマップ(0xa0-0xbf 系)であることを確認し、配列なら不正とする。
    if matches!(&v, Value::Map(_)) {
        return Ok((payload.to_vec(), AppData::new()));
    }
    Err("bad vault payload".into())
}

// ---------------------------------------------------------------------------
// ノード接続ヘルパー
// ---------------------------------------------------------------------------

/// ポリシー判定(§5/§6.2)を経てノードに接続する。
///
/// - clearnet アドレス: モードが許せば直接接続
/// - .onion アドレス、または Onion/Strict モード: 内蔵 arti 経由。
///   Tor ランタイムのブートストラップは初回だけ数十秒かかるため、
///   AppState に保持して使い回す。Tor 接続に失敗しても clearnet に
///   フォールバックしない(§5.3 のフェイルクローズ)。
fn connect_node(state: &AppState, addr: &str) -> Result<BoxedNodeClient, String> {
    let parsed = NodeAddr::parse(addr).map_err(|_| "invalid node address".to_string())?;
    let mode = state
        .app_data
        .lock()
        .map(|d| d.comm_mode)
        .unwrap_or(CommMode::Standard);
    let policy = CommPolicy::new(mode);
    match policy.decide(&parsed) {
        Decision::AllowClearnet => NodeClient::connect(addr)
            .map_err(|_| "node unreachable".to_string())
            .map(|c| c.boxed()),
        Decision::AllowTor => {
            // ランタイムを遅延ブートストラップする。二重起動は mutex で防ぐ。
            let mut guard = state.tor.lock().map_err(|_| "lock poisoned")?;
            if guard.is_none() {
                let rt = kamelio_tor::tor::TorRuntime::bootstrap()
                    .map_err(|_| "tor bootstrap failed".to_string())?;
                *guard = Some(rt);
            }
            let stream = guard
                .as_ref()
                .ok_or("tor unavailable")?
                .connect(&parsed)
                .map_err(|_| "tor connect failed".to_string())?;
            Ok(NodeClient::over_stream(stream).boxed())
        }
        Decision::Deny(_) => Err("この通信モードでは接続できません".into()),
    }
}

/// 自分のメールボックスをノードに登録する(冪等)。
/// あるノードでのメールボックス登録に必要な値(ID とケイパビリティ)。
/// クライアントのロック下で導き、ネットワーク処理はロックを手放してから行う。
struct MailboxRegistration {
    addr: String,
    mbox: Vec<u8>,
    read: zeroize::Zeroizing<[u8; 32]>,
    ack: zeroize::Zeroizing<[u8; 32]>,
    delete: zeroize::Zeroizing<[u8; 32]>,
}

fn mailbox_registration(client: &Client, addr: &str) -> Result<MailboxRegistration, String> {
    let master = client.account().device().mailbox_master();
    let node_id = addr.as_bytes();
    let mbox = mailbox_id_for(master, node_id).to_vec();
    let cap = |op| {
        mailbox::derive_capability(master, node_id, &mbox, op)
            .map(|c| zeroize::Zeroizing::new(*c))
            .map_err(|_| "capability".to_string())
    };
    Ok(MailboxRegistration {
        addr: addr.to_owned(),
        read: cap(MailboxOp::Read)?,
        ack: cap(MailboxOp::Ack)?,
        delete: cap(MailboxOp::Delete)?,
        mbox,
    })
}

/// 登録をノードに送る(クライアントのロックは持たずに呼ぶ)。
fn register_mailbox_at(state: &AppState, reg: &MailboxRegistration) -> Result<(), String> {
    let mut conn = connect_node(state, &reg.addr)?;
    conn.register(&reg.mbox, &reg.read, &reg.ack, &reg.delete)
        .map_err(|_| "register failed".to_string())
}

/// 自分の配送先リスト(プロフィール公開用)。
/// 配送先として公開するノードの上限。送信者は全配送先へ並行して預け入れる
/// ため、増やしすぎると送信コストが跳ねる。手動設定が先頭に来るので、
/// 利用者の選んだノードが必ず優先される。
const MAX_DESTINATIONS: usize = 4;

fn own_destinations(client: &Client, nodes: &[String]) -> Vec<Destination> {
    let master = client.account().device().mailbox_master();
    let device_id = client.account().device().device_id();
    nodes
        .iter()
        .take(MAX_DESTINATIONS)
        .map(|addr| Destination {
            node_id: addr.as_bytes().to_vec(),
            mailbox_id: mailbox_id_for(master, addr.as_bytes()).to_vec(),
            device_id,
        })
        .collect()
}

fn with_client<R>(
    state: &AppState,
    f: impl FnOnce(&mut Client) -> Result<R, String>,
) -> Result<R, String> {
    let mut guard = state.client.lock().map_err(|_| "lock poisoned")?;
    let client = guard.as_mut().ok_or("locked")?;
    f(client)
}

fn with_app_data<R>(
    state: &AppState,
    f: impl FnOnce(&mut AppData) -> R,
) -> Result<R, String> {
    let mut guard = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(f(&mut guard))
}

// ---------------------------------------------------------------------------
// Tauri コマンド
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn get_comm_mode(state: tauri::State<AppState>) -> String {
    let mode = state
        .app_data
        .lock()
        .map(|d| d.comm_mode)
        .unwrap_or(CommMode::Standard);
    match mode {
        CommMode::Standard => "standard",
        CommMode::Relay => "relay",
        CommMode::Onion => "onion",
        CommMode::Strict => "strict",
    }
    .to_string()
}

/// 通信モードを変更する(§5)。Onion/Strict では clearnet 接続をやめ、
/// Tor 以外へのフォールバックは行わない。
#[tauri::command(async)]
pub fn set_comm_mode(mode: String, state: tauri::State<AppState>) -> Result<(), String> {
    let parsed = match mode.as_str() {
        "standard" => CommMode::Standard,
        "relay" => CommMode::Relay,
        "onion" => CommMode::Onion,
        "strict" => CommMode::Strict,
        _ => return Err("unknown mode".into()),
    };
    with_app_data(&state, |d| d.comm_mode = parsed)?;
    persist_vault(&state)
}

#[tauri::command]
pub fn get_nodes(state: tauri::State<AppState>) -> Vec<String> {
    state
        .app_data
        .lock()
        .map(|d| d.nodes.clone())
        .unwrap_or_default()
}
/// 自動発見したノード一覧(読み取り専用。手動 nodes とは別管理)。
#[tauri::command]
pub fn get_discovered_nodes(state: tauri::State<AppState>) -> Vec<String> {
    state
        .app_data
        .lock()
        .map(|d| d.discovered_nodes.clone())
        .unwrap_or_default()
}


/// ノードを設定し、各ノードにメールボックスを登録する。
/// 接続できないノードがあっても登録できたものは残し、最初の失敗を報告する。
#[tauri::command(async)]
pub fn set_nodes(nodes: Vec<String>, state: tauri::State<AppState>) -> Result<(), String> {
    let nodes: Vec<String> = nodes
        .into_iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .take(MAX_NODES)
        .collect();
    // メールボックス登録はクライアントの読み取りだけでできる。登録値はロック下で
    // 導き、ネットワーク処理はロックを手放してから行う(受信・送信を止めない)。
    let mut first_err: Option<String> = None;
    let regs: Vec<MailboxRegistration> = with_client(&state, |c| {
        nodes.iter().map(|addr| mailbox_registration(c, addr)).collect()
    })?;
    for reg in &regs {
        if let Err(e) = register_mailbox_at(&state, reg) {
            if first_err.is_none() {
                first_err = Some(format!("{}: {e}", reg.addr));
            }
        }
    }
    with_app_data(&state, |d| d.nodes = nodes)?;
    persist_vault(&state)?;
    match first_err {
        Some(e) => Err(format!("一部のノードに接続できません: {e}")),
        None => Ok(()),
    }
}

/// 公式標準ノード。バイナリに焼き込まれるシードで、利用者が何も設定しなくても
/// ネットワークに参加できるようにする。真正性はバイナリ(インストーラ)の
/// 真正性に紐づく — 利用者が自分で足す seeds.txt より強い根拠になる。
///
/// 運用者のサーバーが決まったらここにアドレスを追加する。
/// 形式は host:port または xxxx.onion:port。
const BUILTIN_SEEDS: &[&str] = &[
    // 例: "node1.kamelio.example:9393",
];

/// 公式シードのアドレス一覧(有効な形式のものだけ)。
fn builtin_seeds() -> Vec<String> {
    BUILTIN_SEEDS
        .iter()
        .filter(|a| valid_node_addr(a))
        .map(|s| s.to_string())
        .collect()
}

/// 発見の試行間隔(秒)。ポーリングごとに時刻を見て、この間隔を超えたら走る。
const DISCOVERY_INTERVAL: u64 = 600;
/// 1 回の発見でプローブする未知アドレスの上限(ポーリングを長く塞がない)。
const DISCOVERY_PROBES: usize = 4;
/// 告知・収集に使う既知ノードの上限。
const DISCOVERY_FANOUT: usize = 8;

static LAST_DISCOVERY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// seeds.txt(Vault と同じディレクトリ)からブートストラップシードを読む。
/// 1 行 1 アドレス、空行と '#' で始まる行は無視。手動設定ノードと同じく、
/// 発見の最初の足がかりになる(BitTorrent のルータノード相当)。
fn read_seed_file(state: &AppState) -> Vec<String> {
    let path = state.vault_dir.join("seeds.txt");
    let Ok(body) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    body.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| valid_node_addr(l))
        .map(str::to_owned)
        .collect()
}

/// ノード自動発見(PEX)。既知ノードに自分の一覧を告知しつつ相手の一覧を集め、
/// 未知のアドレスは実際に接続してプロトコルを話せたものだけを採用する。
/// 採用したものは Vault に永続化する。間隔内なら何もしない。
///
/// 設計上の注意: 内容はベストエフォート(可用性レベル)。悪意あるノードが
/// 嘘のアドレスを教えることはできるが、オブジェクトの検証はすべて
/// クライアント側の暗号検証で閉じるため、真正性には影響しない。
fn discover_nodes_maybe(app: &tauri::AppHandle, state: &AppState) {
    let now = now();
    let last = LAST_DISCOVERY.load(std::sync::atomic::Ordering::Relaxed);
    if now.saturating_sub(last) < DISCOVERY_INTERVAL {
        return;
    }
    // 同時走行を防ぐため先に時刻を進める(失敗しても次は間隔後)。
    LAST_DISCOVERY.store(now, std::sync::atomic::Ordering::Relaxed);

    let own = own_node_addrs(state);
    let known = state
        .app_data
        .lock()
        .map(|d| effective_nodes(&d, &own))
        .unwrap_or_default();
    let mut candidates: Vec<String> = Vec::new();

    // ノードホスティング: 有効なら起動し、自分のアドレスを
    // Tor 分離回路で告知する(通常の告知経路とは分離 — clearnet だと
    // ホスト IP と onion アドレスが結びついて匿名性が崩れる)。
    start_node_hosting_in_background(app, state);
    gossip_own_node(state, &known);

    // 1. 既知ノードに告知し、相手の一覧を集める。
    for addr in known.iter().take(DISCOVERY_FANOUT) {
        if let Ok(mut conn) = connect_node(state, addr) {
            let _ = conn.announce_nodes(&known);
            if let Ok(theirs) = conn.list_nodes() {
                candidates.extend(theirs);
            }
        }
    }
    // 2. シードも候補に加える(初期状態ではこれが唯一の手がかり)。
    //    公式シードはプローブなしで既知扱いだが、PEX で他ノードへ
    //    伝播させるために候補には含める。
    candidates.extend(read_seed_file(state));
    candidates.extend(builtin_seeds());

    // 3. 未知の候補をプローブする。接続して list_nodes を話せたものだけ採用。
    let mut live: Vec<String> = Vec::new();
    let mut probed = 0usize;
    for cand in candidates {
        if probed >= DISCOVERY_PROBES {
            break;
        }
        if !kamelio_delivery::routable_discovered_addr(&cand)
            || known.contains(&cand)
            || live.contains(&cand)
            || is_own_node(&cand, &own)
        {
            continue;
        }
        probed += 1;
        if let Ok(mut conn) = connect_node(state, &cand) {
            if conn.list_nodes().is_ok() {
                live.push(cand);
            }
        }
    }
    if live.is_empty() {
        return;
    }
    let changed = with_app_data(state, |d| {
        let mut added = false;
        for a in &live {
            if !d.discovered_nodes.contains(a) && !d.nodes.contains(a) {
                d.discovered_nodes.push(a.clone());
                added = true;
            }
        }
        d.discovered_nodes.truncate(MAX_DISCOVERED);
        added
    });
    if let Ok(true) = changed {
        let _ = persist_vault(state);
    }
}

/// ノードホスティング用の Tor 回路分離トークン(§10)。
/// アカウントとは無関係の固定値 — ホスティングという役割だけで分離する。
const HOSTING_ISOLATION: [u8; 32] = *b"kamelio-node-hosting-isolation!!";

/// ノードホスティングの起動段階(UI 表示用)。
#[derive(Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostingPhase {
    /// 未起動(無効、または次の巡回で起動する)。
    #[default]
    Idle,
    /// Tor に接続中(progress に進捗 %)。
    Bootstrapping,
    /// オニオンサービスを公開中。
    Launching,
    /// 公開済み。
    Running,
    /// 失敗(error に分類。巡回ごとに自動で再試行する)。
    Failed,
}

#[derive(Clone, Default, serde::Serialize)]
pub struct HostingStatus {
    pub phase: HostingPhase,
    /// Tor ブートストラップの進捗(0〜100)。
    pub progress: u8,
    /// 失敗の分類("tor_bootstrap" / "launch")。詳細は外部に出さない。
    pub error: Option<String>,
    /// 預かった暗号文を端末に保存できているか(false ならメモリのみ)。
    pub persistent: bool,
}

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
        HOSTING_PROGRESS.store(0, std::sync::atomic::Ordering::Relaxed);
        let r = kamelio_tor::tor::TorRuntime::bootstrap_with_progress(|pct| {
            HOSTING_PROGRESS.store(pct, std::sync::atomic::Ordering::Relaxed);
        });
        match r {
            Ok(rt) => *guard = Some(rt),
            Err(_) => {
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
}

/// ノードの起動(ジャーナルの再生・Tor の準備・公開の再試行を含み、長くかかる)を
/// 別スレッドで行う。ポーリング(受信)を待たせない。起動処理の重複は
/// ensure_node_hosting 自身が状態で防ぐ。
fn start_node_hosting_in_background(app: &tauri::AppHandle, state: &AppState) {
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
    let _ = std::thread::Builder::new()
        .name("kamelio-hosting-start".into())
        .spawn(move || {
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
fn gossip_own_node(state: &crate::AppState, targets: &[String]) {
    let onion = match state.hosting_onion.lock() {
        Ok(h) => match h.as_ref() {
            Some(o) => o.clone(),
            None => return,
        },
        Err(_) => return,
    };
    let guard = match state.tor.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    let rt = match guard.as_ref() {
        Some(r) => r,
        None => return,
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

/// ホスティング用 Tor ブートストラップの進捗(0〜100)。
static HOSTING_PROGRESS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[derive(serde::Serialize)]
pub struct NodeHostingInfo {
    pub enabled: bool,
    /// 起動済みなら onion アドレス(ポートつき)。未起動なら None。
    pub onion_addr: Option<String>,
    /// 起動状況。
    pub status: HostingStatus,
}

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
        let spawned = std::thread::Builder::new()
            .name("kamelio-hosting-start".into())
            .spawn(move || {
                use tauri::Manager;
                let state = app.state::<crate::AppState>();
                ensure_node_hosting(&state);
            });
        if spawned.is_err() {
            // スレッドを作れなければ次の巡回(ポーリング)で起動される。
            set_hosting_status(&state, HostingPhase::Idle, None);
        }
    }
    Ok(())
}

/// 自分の識別情報(ルート鍵・端末リスト・プロフィール・バンドル)を全ノードに公開する。
///
/// プレキーを補充した場合は publish 前に永続化する(公開されたバンドルの
/// 秘密鍵をクラッシュで失わないため)。
#[tauri::command(async)]
pub fn publish_identity(
    display_name: String,
    bio: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    publish_identity_core(&state, Some((&display_name, &bio)))
}

/// 開始時のアカウントのまま `f` を実行する。途中で別アカウントへ切り替わって
/// いたら中断する(client の差し替えより先に世代番号が増えるので、client ロック
/// の下で照合すれば、旧アカウントの client か、中断かのどちらかになる)。
fn with_same_client<R>(
    state: &AppState,
    gen: u64,
    f: impl FnOnce(&mut Client) -> Result<R, String>,
) -> Result<R, String> {
    with_client(state, |c| {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        f(c)
    })
}

/// 識別情報(ルート鍵・端末リスト・プロフィール・バンドル)を全ノードに公開する。
///
/// `profile` が None なら保存済みの表示名・自己紹介で出し直す(自動再公開)。
/// 内容の確定と版の前進は publish_lock で直列化し、保存済みの内容はロックの
/// 内側で読む(手動の変更を自動再公開の古い内容が上書きしないように)。
/// 開始後に別アカウントへ切り替わったら中断する。
fn publish_identity_core(state: &AppState, profile: Option<(&str, &str)>) -> Result<(), String> {
    // 世代・保存済みの内容・接続先は、アカウント差し替えと同じ persist_lock の下で
    // 一緒に読む(新しい世代と古いアカウントのデータを組み合わせないように)。
    let own = own_node_addrs(state);
    let (gen, nodes) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let nodes = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| effective_nodes(&d, &own))?;
        (gen, nodes)
    };
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    if let Some((n, b)) = profile {
        if n.trim().is_empty() {
            return Err("display name required".into());
        }
        if n.chars().count() > MAX_PROFILE_CHARS || b.chars().count() > MAX_PROFILE_CHARS {
            return Err("profile too long".into());
        }
    }

    // 1. 版の計算: 到達できる全ノードの現行版を観測して最大を取り、
    //    ローカル記録と大きい方に +1(§17。ノード間の版の偏りでも単調性を保つ)。
    let now = now();
    let mut observed: Option<u64> = None;
    let (own_aid, own_rvk) = with_same_client(state, gen, |c| {
        Ok((c.account().account_id(), c.account().root().verifying_key()))
    })?;
    for addr in &nodes {
        if let Ok(mut conn) = connect_node(state, addr) {
            if let Ok(Some((v, _, _))) = Client::fetch_profile(&mut conn, &own_aid, &own_rvk) {
                observed = Some(match observed {
                    Some(cur) => cur.max(v),
                    None => v,
                });
            }
        }
    }

    // 2. 状態変更をまとめて行う: プレキー補充 + プロフィール版の前進 +
    //    端末リスト版の前進。公開前に必ず永続化する(§15.7)。
    //    永続化前に公開すると、クラッシュ後に同じ版で別内容を署名しかねない。
    //    公開の直列化(publish_lock)はこの区間だけ: 公開する内容はここで確定し、
    //    後から確定した方がより大きな版を持つので、ネットワーク送信の順序が前後
    //    しても、最後に確定した内容がノードに残る(手動の変更を自動が上書きしない)。
    //    差し替えと同じ persist_lock の下で、世代を確かめてから行う。
    let (profile_version, dl_version, bundle_epoch, display_name, bio) = {
        let _publishing = state.publish_lock.lock().map_err(|_| "lock poisoned")?;
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let (display_name, bio) = match profile {
            Some((n, b)) => (n.trim().to_owned(), b.trim().to_owned()),
            None => state
                .app_data
                .lock()
                .map(|d| (d.profile_name.clone(), d.profile_bio.clone()))
                .map_err(|_| "lock poisoned")?,
        };
        if display_name.is_empty() {
            return Err("display name required".into());
        }
        let profile_version = with_same_client(state, gen, |c| {
            c.ensure_prekey_stock(5, 5)
                .map_err(|_| "prekey replenish failed".to_string())?;
            c.advance_profile_version(observed)
                .map_err(|_| "profile version overflow".to_string())
        })?;
        let (dl_version, bundle_epoch) = with_app_data(state, |d| {
            d.device_list_version = d.device_list_version.saturating_add(1);
            d.bundle_epoch = d.bundle_epoch.saturating_add(1);
            // 自動再公開で同じ内容を出し直せるよう、公開する内容も保存しておく。
            d.profile_name = display_name.clone();
            d.profile_bio = bio.clone();
            d.needs_manual_publish = false;
            (d.device_list_version, d.bundle_epoch)
        })?;
        crate::persist_vault_locked(state)?;
        (profile_version, dl_version, bundle_epoch, display_name, bio)
    };

    let expires = now + 30 * 86400;
    let mut published = 0usize;
    let mut first_err: Option<String> = None;
    // 公開の前に、到達できる全ノードでメールボックス登録を保証する(冪等)。
    if let Ok(regs) = with_same_client(state, gen, |c| {
        nodes
            .iter()
            .map(|addr| mailbox_registration(c, addr))
            .collect::<Result<Vec<_>, String>>()
    }) {
        for reg in &regs {
            let _ = register_mailbox_at(state, reg);
        }
    }
    for addr in &nodes {
        let r = (|| -> Result<(), String> {
            let mut conn = connect_node(state, addr)?;
            with_same_client(state, gen, |c| {
                c.publish_root_key(&mut conn, now, expires)
                    .map_err(|_| "root key publish failed".to_string())?;
                c.publish_device_list(&mut conn, dl_version, now, DEVICE_LIST_TTL_SECS, expires)
                    .map_err(|_| "device list publish failed".to_string())?;
                let destinations = own_destinations(c, &nodes);
                c.publish_profile_with_destinations(
                    &mut conn,
                    &display_name,
                    &bio,
                    destinations,
                    profile_version,
                    now,
                    expires,
                )
                .map_err(|_| "profile publish failed".to_string())?;
                c.publish_bundle(&mut conn, bundle_epoch, now, expires)
                    .map_err(|_| "bundle publish failed".to_string())?;
                Ok(())
            })?;
            Ok(())
        })();
        match r {
            Ok(()) => published += 1,
            Err(e) if e == "account switched" => return Err(e),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(format!("{addr}: {e}"));
                }
            }
        }
    }
    if published == 0 {
        return Err(format!(
            "どのノードにも公開できませんでした: {}",
            first_err.unwrap_or_default()
        ));
    }
    // 公開時刻の記録(自動再公開の基準)。失敗しても次回の判定が早まるだけ。
    if let Ok(_persist) = state.persist_lock.lock() {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
            && with_app_data(state, |d| d.last_identity_publish = now).is_ok()
        {
            let _ = crate::persist_vault_locked(state);
        }
    }
    Ok(())
}

/// 公開情報の状態(設定画面の表示用)。
#[derive(serde::Serialize)]
pub struct PublishStatus {
    /// 公開情報が期限切れで、利用者の再公開が必要。
    pub needs_manual_publish: bool,
    /// 最後に公開した時刻(UNIX 秒、未公開なら 0)。
    pub last_publish: u64,
}

#[tauri::command(async)]
pub fn get_publish_status(state: tauri::State<AppState>) -> PublishStatus {
    state
        .app_data
        .lock()
        .map(|d| PublishStatus {
            needs_manual_publish: d.needs_manual_publish,
            last_publish: d.last_identity_publish,
        })
        .unwrap_or(PublishStatus {
            needs_manual_publish: false,
            last_publish: 0,
        })
}

/// 端末リストの署名上の有効期限。ノードの保管期限(30 日)と同じにする。
/// プロフィール・バンドルもノード上で 30 日で消えるので、これより短くすると
/// 「しばらくアプリを開いていない相手に DM できない」期間が無意味に延びる。
/// 公開中は 3 日ごとに出し直すので、失効(削除済み端末)の反映もこの周期で進む。
const DEVICE_LIST_TTL_SECS: u64 = 30 * 86400;

/// 識別情報の再公開間隔。端末リストの署名有効期限・ノードの保管期限(30 日)より
/// 十分短くし、数日アプリを開かなくても切れないようにする。
const IDENTITY_REFRESH_SECS: u64 = 3 * 86400;
/// 自分の投稿の期限延長の間隔(ノードの保管期限 30 日に対して)。
const POST_REFRESH_SECS: u64 = 7 * 86400;
/// 自動再公開の失敗時に、次に試すまでの最短間隔(ポーリングごとの再試行を防ぐ)。
const REPUBLISH_RETRY_SECS: u64 = 600;
/// 自動再公開の実行中(バックグラウンドで 1 つだけ走らせる)。
static REPUBLISH_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 期限切れ前の自動再公開が必要なら、バックグラウンドで始める(ポーリングから呼ぶ)。
///
/// 最終公開時刻は Vault に保存されるので、アプリを長く閉じていた場合も起動後の
/// 最初のポーリングで追いつく。ネットワーク処理は長くかかりうるので、ポーリング
/// (受信)を待たせないよう別スレッドで行う。試行間隔はアカウントごとに管理する。
fn republish_maybe(app: &tauri::AppHandle, state: &AppState) {
    let now = now();
    // 実行中なら何もしない(試行時刻も進めない — 進めると、切り替え後のアカウントの
    // 期限切れ前の再公開が無駄に遅れる)。
    if REPUBLISH_RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let due = with_app_data(state, |d| {
        if now.saturating_sub(d.last_republish_attempt) < REPUBLISH_RETRY_SECS {
            return false;
        }
        // 一度も公開していない(表示名が無く、取り戻しの確認も済んだ)アカウントは対象外。
        let never_published = d.profile_name.is_empty() && d.profile_lookup_done;
        let id_due = !never_published
            && now.saturating_sub(d.last_identity_publish) >= IDENTITY_REFRESH_SECS;
        let posts_due = now.saturating_sub(d.last_post_refresh) >= POST_REFRESH_SECS;
        if id_due || posts_due {
            d.last_republish_attempt = now;
            true
        } else {
            false
        }
    })
    .unwrap_or(false);
    if !due {
        REPUBLISH_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        return;
    }
    let app = app.clone();
    let spawned = std::thread::Builder::new()
        .name("kamelio-republish".into())
        .spawn(move || {
            use tauri::Manager;
            let state = app.state::<AppState>();
            run_republish(&state);
            REPUBLISH_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        });
    if spawned.is_err() {
        REPUBLISH_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

fn run_republish(state: &AppState) {
    let now = now();
    // 世代とアプリデータは、差し替えと同じ persist_lock の下で一緒に読む。
    let Ok((gen, (name_empty, lookup_done, last_id, last_posts))) =
        state.persist_lock.lock().map_err(|_| ()).and_then(|_persist| {
            let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
            state
                .app_data
                .lock()
                .map(|d| {
                    (
                        gen,
                        (
                            d.profile_name.is_empty(),
                            d.profile_lookup_done,
                            d.last_identity_publish,
                            d.last_post_refresh,
                        ),
                    )
                })
                .map_err(|_| ())
        })
    else {
        return;
    };
    if now.saturating_sub(last_id) >= IDENTITY_REFRESH_SECS {
        if name_empty && !lookup_done {
            // 自動再公開の導入前に公開したアカウントは表示名が保存されていない。
            // ノード上の自分のプロフィール(署名検証済み)から一度だけ取り戻す。
            // どのノードからも応答が無ければ(オフライン・Tor 準備中)、確認済みに
            // しない(次の機会にもう一度確かめる)。
            if let Ok(found) = own_published_profile(state, gen) {
                if let Ok(_persist) = state.persist_lock.lock() {
                    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
                        && with_app_data(state, |d| {
                            d.profile_lookup_done = true;
                            match &found {
                                Some((n, b)) => {
                                    d.profile_name = n.clone();
                                    d.profile_bio = b.clone();
                                }
                                // 以前に公開した(端末リストの版が進んでいる)のに、ノード上の
                                // プロフィールが既に期限切れで取り戻せない。自動では出し直せない
                                // ので、画面で手動の再公開を促す。
                                None if d.device_list_version > 0 => d.needs_manual_publish = true,
                                None => {}
                            }
                        })
                        .is_ok()
                    {
                        let _ = crate::persist_vault_locked(state);
                    }
                }
            }
        }
        // 表示名が無い(未公開・手動の再公開待ち)なら出し直さない(無駄な通信をしない)。
        // 保存済みの内容は publish_identity_core がロックの内側で読み直す。
        let has_name = state
            .app_data
            .lock()
            .map(|d| !d.profile_name.is_empty())
            .unwrap_or(false);
        if has_name {
            let _ = publish_identity_core(state, None);
        }
    }
    if now.saturating_sub(last_posts) >= POST_REFRESH_SECS
        && matches!(refresh_own_posts(state), Ok(true))
    {
        if let Ok(_persist) = state.persist_lock.lock() {
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
                && with_app_data(state, |d| d.last_post_refresh = now).is_ok()
            {
                let _ = crate::persist_vault_locked(state);
            }
        }
    }
}

/// ノード上の自分のプロフィール(ルート鍵で検証)の表示名・自己紹介。
/// どのノードからも応答が無ければ Err(公開の有無を判断できない)。
fn own_published_profile(state: &AppState, gen: u64) -> Result<Option<(String, String)>, ()> {
    let own = own_node_addrs(state);
    let nodes = {
        let _persist = state.persist_lock.lock().map_err(|_| ())?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(());
        }
        state
            .app_data
            .lock()
            .map(|d| effective_nodes(&d, &own))
            .map_err(|_| ())?
    };
    let (aid, rvk) = with_same_client(state, gen, |c| {
        Ok((c.account().account_id(), c.account().root().verifying_key()))
    })
    .map_err(|_| ())?;
    let mut answered = false;
    let mut best: Option<(u64, String, String)> = None;
    for addr in &nodes {
        let Ok(mut conn) = connect_node(state, addr) else {
            continue;
        };
        match Client::fetch_profile(&mut conn, &aid, &rvk) {
            Ok(Some((v, name, bio))) => {
                answered = true;
                if best.as_ref().is_none_or(|(bv, _, _)| v > *bv) {
                    best = Some((v, name, bio));
                }
            }
            Ok(None) => answered = true,
            Err(_) => {}
        }
    }
    if !answered {
        return Err(());
    }
    Ok(best
        .filter(|(_, n, _)| !n.trim().is_empty())
        .map(|(_, n, b)| {
            (
                n.chars().take(MAX_PROFILE_CHARS).collect(),
                b.chars().take(MAX_PROFILE_CHARS).collect(),
            )
        }))
}

/// 1 回の期限延長で扱う投稿数(新しい順)。残りは続きの位置から次の機会に行う。
const MAX_REFRESH_POSTS: u64 = 4096;

/// 自分(この端末)の投稿をノードから集め、検証したうえで全ノードに置き直す。
///
/// ノードは同じ内容の再 put を期限の延長として受理する。持っていないノードには
/// 新規に置かれる(ノード間の複製を兼ねる)。ノードが返したバイト列は自分の
/// 端末鍵の署名とキーの対応を検証してから使う(偽物を広めない)。
/// 戻り値: Ok(true) = 全件を延長し終えた、Ok(false) = 今回の分は済んだが続きがある
/// (続きは `post_refresh_cursor` から次の機会に行う)。
fn refresh_own_posts(state: &AppState) -> Result<bool, String> {
    use kamelio_core::objects::{PublicPost, SignedObject};
    // 世代と接続先は、アカウント差し替えと同じ persist_lock の下で一緒に読む
    // (別アカウントのノードへ投稿を置かないように)。
    let own = own_node_addrs(state);
    let (gen, nodes, cursor) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let (nodes, cursor) = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| (effective_nodes(&d, &own), d.post_refresh_cursor))?;
        (gen, nodes, cursor)
    };
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let (account, device_id, device_vk, next_seq) = with_same_client(state, gen, |c| {
        Ok((
            c.account().account_id(),
            c.account().device().device_id(),
            c.account().device().verifying_key(),
            c.feed_sequence().0,
        ))
    })?;
    if next_seq == 0 {
        return Ok(true); // まだ投稿していない
    }
    /// ノードごとの接続状態。
    struct Slot {
        addr: String,
        conn: Option<BoxedNodeClient>,
        /// 期限延長に対応していないとみなした(自分が返した内容そのものの再公開を
        /// 拒否した)。以後は置きに行かない。
        rejects_puts: bool,
        /// 接続できなかった。この回の残りでは使わない(Tor の接続待ちを何千回も
        /// 繰り返さない)。
        dead: bool,
    }
    /// 1 回の要求。通信の失敗(Io など)のときだけ 1 度張り直して再試行する。
    /// ノードの拒否(NodeError)では張り直さない(無駄な Tor 回路を作らない)。
    fn call<R>(
        state: &AppState,
        slot: &mut Slot,
        mut f: impl FnMut(&mut BoxedNodeClient) -> Result<R, kamelio_net::client::NetError>,
    ) -> Result<R, kamelio_net::client::NetError> {
        if slot.dead {
            return Err(kamelio_net::client::NetError::BadResponse);
        }
        if slot.conn.is_none() {
            slot.conn = connect_node(state, &slot.addr).ok();
            slot.dead = slot.conn.is_none();
        }
        let Some(c) = slot.conn.as_mut() else {
            return Err(kamelio_net::client::NetError::BadResponse);
        };
        match f(c) {
            Err(kamelio_net::client::NetError::Io(_)) | Err(kamelio_net::client::NetError::BadResponse) => {
                slot.conn = connect_node(state, &slot.addr).ok();
                slot.dead = slot.conn.is_none();
                let c = slot.conn.as_mut().ok_or(kamelio_net::client::NetError::BadResponse)?;
                f(c)
            }
            other => other,
        }
    }
    let mut slots: Vec<Slot> = nodes
        .iter()
        .map(|addr| {
            let conn = connect_node(state, addr).ok();
            Slot {
                addr: addr.clone(),
                dead: conn.is_none(),
                conn,
                rejects_puts: false,
            }
        })
        .collect();
    if slots.iter().all(|s| s.dead) {
        return Err("no node reachable".into());
    }
    // タイムラインの検証は連番 0 からのハッシュ連鎖をたどるので、古い投稿が
    // 1 件でも消えると以降がすべて表示されなくなる。古いものも含めて全件を
    // 延長する。1 回に扱うのは MAX_REFRESH_POSTS 件までで、残りは続きの位置
    // (cursor)を保存して次の機会(再試行間隔後)に続ける。キーは投稿確定後の
    // 連番(= device_sequence + 1)で置かれている(publish_post_cmd)。CLI 由来の
    // device_sequence と同じキーも許す。
    let top = if cursor == 0 || cursor > next_seq { next_seq } else { cursor };
    let lowest = top.saturating_sub(MAX_REFRESH_POSTS.saturating_sub(1));
    let expires = now() + 30 * 86400;
    // 置き直せなかった投稿: (拒否したノード, 通信の失敗があったか)。
    let mut unstored: Vec<(Vec<usize>, bool)> = Vec::new();
    for key_seq in (lowest..=top).rev() {
        // 途中でアカウントが切り替わったら中断する(別アカウントの通信に混ぜない)。
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        if slots.iter().all(|s| s.dead) {
            return Err("no node reachable".into());
        }
        let key = kamelio_client::social::post_key(&account, &device_id, key_seq);
        // どれかのノードから、検証できる本物を 1 つ得る。
        let mut bytes: Option<Vec<u8>> = None;
        let mut source: Option<usize> = None;
        let mut lookup_transport_failed = false;
        for (si, slot) in slots.iter_mut().enumerate() {
            // 接続できなかったノードは飛ばす(通信の失敗としては数えない — 数えると、
            // どこにも無い投稿のたびに失敗になり、延長がいつまでも完了しない)。
            if slot.dead {
                continue;
            }
            let b = match call(state, slot, |c| {
                c.get_object(kamelio_net::protocol::objkind::POST, &key)
            }) {
                Ok(Some((_v, b))) => b,
                Ok(None) | Err(kamelio_net::client::NetError::NodeError(_)) => continue,
                Err(_) => {
                    lookup_transport_failed = true;
                    continue;
                }
            };
            let Ok(signed) = SignedObject::<PublicPost>::decode_envelope(&b) else {
                continue;
            };
            let p = &signed.payload;
            let key_ok = key_seq == p.device_sequence.saturating_add(1)
                || key_seq == p.device_sequence;
            if signed.verify(&device_vk).is_ok()
                && p.author_id == account
                && p.device_id == device_id
                && key_ok
            {
                bytes = Some(b);
                source = Some(si);
                break;
            }
        }
        let Some(bytes) = bytes else {
            // 通信の失敗で確かめられなかった投稿は、未延長として数える(全ノードで
            // 本当に見つからない=既に消えた投稿は、延長しようがないので数えない)。
            if lookup_transport_failed {
                unstored.push((Vec::new(), true));
            }
            continue;
        };
        let mut stored = 0usize;
        let mut rejected_by: Vec<usize> = Vec::new();
        let mut transport_failed = false;
        for (i, slot) in slots.iter_mut().enumerate() {
            if slot.rejects_puts || slot.dead {
                continue;
            }
            match call(state, slot, |c| {
                c.put_object(kamelio_net::protocol::objkind::POST, &key, 1, &bytes, expires)
            }) {
                Ok(()) => stored += 1,
                Err(kamelio_net::client::NetError::NodeError(_)) => {
                    // そのノード自身が返した内容と同じものの再公開を拒否したなら、期限延長
                    // (同一内容の再公開)に対応していない。他ノードの拒否は、そのキーだけの
                    // 事情(第三者による差し替え・容量など)かもしれないので未延長に数える。
                    if source == Some(i) {
                        slot.rejects_puts = true;
                    }
                    rejected_by.push(i);
                }
                Err(_) => transport_failed = true,
            }
        }
        if stored == 0 {
            unstored.push((rejected_by, transport_failed));
        }
    }
    // 置き直せなかった投稿のうち、通信の失敗があったもの、または期限延長に対応して
    // いる(と最後まで判定された)ノードに拒否されたものだけを未延長とする。全ノードが
    // 未対応だった投稿は、再試行しても変わらないので失敗にしない(判定はループの後で
    // 行う — 未対応と分かるまでの最初の数件を失敗に数えないように)。
    let missed = unstored.iter().any(|(rejected_by, transport_failed)| {
        *transport_failed || rejected_by.iter().any(|&i| !slots[i].rejects_puts)
    });
    if missed {
        return Err("post refresh incomplete".into());
    }
    // 続きの位置を保存する(0 は「最上位から」の意味。全件済みなら 0 に戻す)。
    let done = lowest == 0;
    let next_cursor = if done { 0 } else { lowest };
    if let Ok(_persist) = state.persist_lock.lock() {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
            && with_app_data(state, |d| d.post_refresh_cursor = next_cursor).is_ok()
        {
            let _ = crate::persist_vault_locked(state);
        }
    }
    Ok(done)
}

/// アカウント ID からピアを発見し、連絡先に追加する。
/// ルート鍵 → 端末リスト → プロフィールの順に検証しながら取得する(§7.2)。
#[tauri::command(async)]
pub fn add_contact(account_hex: String, state: tauri::State<AppState>) -> Result<(), String> {
    let account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    let own = own_node_addrs(&state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    let mut found: Option<(String, Vec<ContactDevice>)> = None;
    let mut last_err = String::new();
    for addr in &nodes {
        let r = (|| -> Result<Option<(String, Vec<ContactDevice>)>, String> {
            let mut conn = connect_node(&state, addr)?;
            with_client(&state, |c| {
                let Some((list, _root_vk)) = c
                    .fetch_device_list_by_account(&mut conn, &account)
                    .map_err(|_| "fetch failed".to_string())?
                else {
                    return Ok(None);
                };
                // 期限切れの端末リストは使わない(古いリストの再提示で、削除済みの
                // 端末を連絡先に登録させられるのを防ぐ)。
                if now() >= list.expires_at {
                    return Err("peer device list expired".to_string());
                }
                let devices: Vec<ContactDevice> = list
                    .devices
                    .iter()
                    .map(|d| ContactDevice {
                        device_id_hex: hex_encode(&d.device_id),
                        vk_hex: hex_encode(&d.verify_key),
                    })
                    .collect();
                // 表示名はプロフィールから(なくても追加はできる)。
                let name = c
                    .fetch_profile_by_account(&mut conn, &account)
                    .ok()
                    .flatten()
                    .map(|(_v, name, _bio, _vk)| name)
                    .unwrap_or_default();
                Ok(Some((name, devices)))
            })
        })();
        match r {
            Ok(Some(f)) => {
                found = Some(f);
                break;
            }
            Ok(None) => {}
            Err(e) => last_err = e,
        }
    }
    let (name, devices) = found.ok_or(if last_err.is_empty() {
        "アカウントが見つかりません。相手が公開済みか確認してください".to_string()
    } else {
        last_err
    })?;
    if devices.is_empty() {
        return Err("そのアカウントには端末がありません".into());
    }

    with_app_data(&state, |d| {
        let name = if name.is_empty() {
            format!("{}…", &account_hex.trim()[..8])
        } else {
            name
        };
        match d.contacts.iter_mut().find(|c| c.account_hex == account_hex.trim()) {
            Some(c) => {
                c.display_name = name;
                c.devices = devices;
            }
            None => {
                if d.contacts.len() < MAX_CONTACTS {
                    d.contacts.push(Contact {
                        account_hex: account_hex.trim().to_string(),
                        display_name: name,
                        devices,
                    });
                }
            }
        }
    })?;
    persist_vault(&state)?;
    Ok(())
}

#[derive(Serialize)]
pub struct ContactInfo {
    pub account: String,
    pub name: String,
    pub devices: usize,
}

#[tauri::command]
pub fn list_contacts(state: tauri::State<AppState>) -> Vec<ContactInfo> {
    state
        .app_data
        .lock()
        .map(|d| {
            d.contacts
                .iter()
                .map(|c| ContactInfo {
                    account: c.account_hex.clone(),
                    name: c.display_name.clone(),
                    devices: c.devices.len(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// DM を送信する。相手の全端末へ個別に暗号化し、相手の公開配送先すべてへ預け入れる。
///
/// 永続化規律: 全暗号文の生成 → Vault 永続化 → 預け入れ。
/// 途中でクラッシュしてもラチェット位置が巻き戻らず、メッセージ鍵は再利用されない。
/// 相手の端末・配送先を発見する。ノードは順に試し、最初に成功した
/// ところで打ち切る。返り値は端末ごとの (PeerDevice, 配送先) の一覧。
/// 発見した相手端末と配送先、端末検証鍵(グループ名簿用)。
pub struct PeerJob {
    pub peer: PeerDevice,
    pub dests: Vec<Destination>,
    pub vk_bytes: Vec<u8>,
}

fn discover_peer_devices(
    state: &AppState,
    nodes: &[String],
    account: &AccountId,
    now: u64,
) -> Result<Vec<PeerJob>, String> {
    let mut jobs: Vec<PeerJob> = Vec::new();
    let mut discovery_err = String::new();
    'outer: for addr in nodes {
        let r = (|| -> Result<(), String> {
            let mut conn = connect_node(state, addr)?;
            let discovered = with_client(state, |c| {
                let mut out: Vec<PeerJob> = Vec::new();
                let list = match c
                    .fetch_device_list_by_account(&mut conn, account)
                    .map_err(|_| "discovery failed".to_string())?
                {
                    Some((l, _root)) => l,
                    None => return Err("peer not found".to_string()),
                };
                // 期限切れの端末リストには送らない(悪意あるノードが古いリストを
                // 再提示して、削除済みの端末宛てに暗号化させるのを防ぐ)。
                if now >= list.expires_at {
                    return Err("peer device list expired".to_string());
                }
                let root_vk = match Client::fetch_root_key(&mut conn, account)
                    .map_err(|_| "discovery failed".to_string())?
                {
                    Some(vk) => vk,
                    None => return Err("peer not found".to_string()),
                };
                let profile = Client::fetch_profile_full(&mut conn, account, &root_vk)
                    .map_err(|_| "discovery failed".to_string())?
                    .ok_or("peer profile not found")?;
                for entry in &list.devices {
                    let vk = HybridVerifyingKey::from_bytes(&entry.verify_key)
                        .map_err(|_| "bad device key".to_string())?;
                    let Some(bundle) = Client::fetch_bundle(
                        &mut conn,
                        account,
                        &entry.device_id,
                        &vk,
                        now,
                    )
                    .map_err(|_| "discovery failed".to_string())?
                    else {
                        continue;
                    };
                    let peer = PeerDevice {
                        account: *account,
                        device_id: entry.device_id,
                        ikx_public: X25519PublicKey::from_bytes(entry.ikx_public),
                        bundle,
                    };
                    let dests: Vec<Destination> = profile
                        .destinations
                        .iter()
                        .filter(|d| d.device_id == entry.device_id)
                        .cloned()
                        .collect();
                    out.push(PeerJob {
                        peer,
                        dests,
                        vk_bytes: entry.verify_key.clone(),
                    });
                }
                Ok(out)
            })?;
            jobs.extend(discovered);
            Ok(())
        })();
        match r {
            Ok(()) => break 'outer,
            Err(e) => discovery_err = e,
        }
    }
    if jobs.is_empty() {
        return Err(if discovery_err.is_empty() {
            "相手を発見できません".into()
        } else {
            discovery_err
        });
    }
    Ok(jobs)
}

fn hex_to_32(hex_str: &str) -> Option<[u8; 32]> {
    let b = hex_decode(hex_str)?;
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Some(out)
}

/// 暗号文の預け入れ(冗長配送)。届いた箇所数を返す。
fn deposit_to_dests(
    state: &AppState,
    dests: &[Destination],
    blob: &[u8],
    expires: u64,
) -> usize {
    let mut delivered = 0usize;
    for dest in dests {
        let addr = String::from_utf8_lossy(&dest.node_id).to_string();
        if let Ok(mut conn) = connect_node(state, &addr) {
            if conn.deposit(&dest.mailbox_id, blob, expires).is_ok() {
                delivered += 1;
            }
        }
    }
    delivered
}

#[tauri::command(async)]
pub fn create_group(state: tauri::State<AppState>) -> Result<String, String> {
    let gid = with_client(&state, |c| Ok(c.create_group()))?;
    persist_vault(&state)?;
    Ok(hex_encode(&gid))
}

#[derive(Serialize)]
pub struct GroupInfo {
    pub id: String,
    pub members: usize,
    pub is_creator: bool,
}

#[tauri::command]
pub fn list_groups(state: tauri::State<AppState>) -> Vec<GroupInfo> {
    with_client(&state, |c| {
        Ok(c.group_ids()
            .iter()
            .map(|g| GroupInfo {
                id: hex_encode(g),
                members: c.group_members(g).len(),
                is_creator: c.is_group_creator(g),
            })
            .collect())
    })
    .unwrap_or_default()
}

/// 連絡先をグループに招待する。相手の全端末を名簿に追加し、各端末に
/// シードつき配布を送る。永続化規律: 名簿変更と配布の組み立て(状態変更)
/// → 永続化 → 配送、の順を守る。
#[tauri::command(async)]
pub fn invite_to_group(
    group_hex: String,
    account_hex: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    let own = own_node_addrs(&state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let now = now();
    let jobs = discover_peer_devices(&state, &nodes, &account, now)?;

    // 1. 名簿に相手の全端末を追加する(まだネットワークには出さない)。
    //    新しいメンバーにはシードつき配布、既存メンバーには名簿更新を送る
    //    (送らないと既存メンバーが新メンバーの署名を検証できない)。
    let invitee_account = account;
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    let existing_accounts: Vec<AccountId> = with_client(&state, |c| {
        // 作成者でなければ名簿を変えられない。
        if !c.is_group_creator(&gid) {
            return Err("グループの作成者だけが招待できます".to_string());
        }
        let mine = c.account().account_id();
        let prior: Vec<AccountId> = c
            .group_members(&gid)
            .iter()
            .map(|m| m.account)
            .filter(|a| *a != mine && *a != invitee_account)
            .collect();
        for job in &jobs {
            let entry = kamelio_client::MemberEntry {
                account: job.peer.account,
                device: job.peer.device_id,
                device_vk: job.vk_bytes.clone(),
            };
            // 既にメンバーなら追加はスキップ(配布は送る — 未達に備える)。
            let already = c
                .group_members(&gid)
                .iter()
                .any(|m| m.account == job.peer.account && m.device == job.peer.device_id);
            if !already {
                c.group_add_member(&gid, entry)
                    .map_err(|_| "add member failed".to_string())?;
            }
        }
        Ok(prior)
    })?;

    // 2. 新メンバーへのシードつき配布と、既存メンバーへの名簿更新を組み立てる。
    //    既存メンバーの発見に失敗しても招待自体は続ける(名簿更新は次の機会に)。
    let mut existing_jobs: Vec<PeerJob> = Vec::new();
    let mut uniq = existing_accounts.clone();
    uniq.sort();
    uniq.dedup();
    for acc in &uniq {
        if let Ok(found) = discover_peer_devices(&state, &nodes, acc, now) {
            existing_jobs.extend(found);
        }
    }
    with_client(&state, |c| {
        for job in jobs.iter().chain(existing_jobs.iter()) {
            let roster_only = job.peer.account != invitee_account;
            let blob = c
                .send_group_distribution(&job.peer, &gid, roster_only, now)
                .map_err(|_| "distribution failed".to_string())?;
            prepared.push((job.dests.clone(), blob));
        }
        Ok(())
    })?;

    // 3. 名簿変更とセッション状態を永続化してから配送する。
    persist_vault(&state)?;

    // 4. 各端末の配送先へ預ける。
    let expires = now + 30 * 86400;
    let mut delivered = 0usize;
    for (dests, blob) in &prepared {
        delivered += deposit_to_dests(&state, dests, blob, expires);
    }
    if delivered == 0 {
        return Err("招待は保存しましたが、どの配送先にも届けられませんでした".into());
    }
    Ok(())
}

/// 招待されたグループに自分のシードを配布する(保留分の処理)。
/// メンバー各自がシードを配布しないと、他メンバーはその送信者を検証できない。
/// ポーリングで Invited を受けたときフラグが立ち、ここで処理する。
fn process_pending_seed_distributions(state: &AppState) {
    let pending: Vec<String> = state
        .app_data
        .lock()
        .map(|d| d.pending_seed_groups.clone())
        .unwrap_or_default();
    if pending.is_empty() {
        return;
    }
    let own = own_node_addrs(state);
    let nodes = state
        .app_data
        .lock()
        .map(|d| effective_nodes(&d, &own))
        .unwrap_or_default();
    if nodes.is_empty() {
        return;
    }
    let now = now();
    for group_hex in &pending {
        let Some(gid) = hex_to_32(group_hex) else {
            continue;
        };
        // メンバー(自分以外)を発見してシードつき配布を送る。
        let members = with_client(state, |c| {
            let mine = c.account().account_id();
            Ok(c.group_members(&gid)
                .into_iter()
                .filter(|m| m.account != mine)
                .collect::<Vec<_>>())
        })
        .unwrap_or_default();
        let mut accounts: Vec<AccountId> = members.iter().map(|m| m.account).collect();
        accounts.sort();
        accounts.dedup();
        let mut jobs: Vec<PeerJob> = Vec::new();
        for acc in &accounts {
            if let Ok(found) = discover_peer_devices(state, &nodes, acc, now) {
                jobs.extend(found);
            }
        }
        if jobs.is_empty() {
            // 届くメンバーがいない。次のポーリングでまた試す。
            continue;
        }
        let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
        if with_client(state, |c| {
            for job in &jobs {
                let blob = c
                    .send_group_distribution(&job.peer, &gid, false, now)
                    .map_err(|_| "distribution failed".to_string())?;
                prepared.push((job.dests.clone(), blob));
            }
            Ok(())
        })
        .is_err()
        {
            continue;
        }
        if persist_vault(state).is_err() {
            continue;
        }
        let expires = now + 30 * 86400;
        let mut delivered = 0usize;
        for (dests, blob) in &prepared {
            delivered += deposit_to_dests(state, dests, blob, expires);
        }
        if delivered > 0 {
            // 配布できたのでフラグを降ろして永続化する。
            let cleared = with_app_data(state, |d| {
                d.pending_seed_groups.retain(|g| g != group_hex);
            });
            if cleared.is_ok() {
                let _ = persist_vault(state);
            }
        }
    }
}

/// グループにメッセージを送る。Sender Keys で 1 回だけ暗号化し、
/// メンバーごとの 1対1 チャネルに包んで配送する。
#[tauri::command(async)]
pub fn send_group_message(
    group_hex: String,
    body: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    if body.trim().is_empty() {
        return Err("empty message".into());
    }
    if body.len() > 8192 {
        return Err("message too long".into());
    }
    let own = own_node_addrs(&state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let now = now();

    // 1. 自分以外のメンバーをアカウントごとに発見する(端末・配送先)。
    let members = with_client(&state, |c| {
        let mine = c.account().account_id();
        Ok(c.group_members(&gid)
            .into_iter()
            .filter(|m| m.account != mine)
            .collect::<Vec<_>>())
    })?;
    // アカウントごとに 1 回だけ発見する。
    let mut accounts: Vec<AccountId> =
        members.iter().map(|m| m.account).collect();
    accounts.sort();
    accounts.dedup();
    let mut jobs: Vec<PeerJob> = Vec::new();
    for acc in &accounts {
        // 届かないメンバーがいても他には送る(スキップ)。
        if let Ok(found) = discover_peer_devices(&state, &nodes, acc, now) {
            jobs.extend(found);
        }
    }

    // 2. Sender Keys で 1 回暗号化し、メンバー端末ごとのチャネルに包む
    //    (まだネットワークには出さない)。
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    with_client(&state, |c| {
        let payload = c
            .group_encrypt(&gid, body.trim().as_bytes())
            .map_err(|_| "encrypt failed".to_string())?;
        for job in &jobs {
            let blob = c
                .send_group_payload(&job.peer, payload.clone(), now)
                .map_err(|_| "wrap failed".to_string())?;
            prepared.push((job.dests.clone(), blob));
        }
        Ok(())
    })?;

    // 3. 自分の表示用の記録を入れて、チェーン進行を含めて永続化する。
    //    ここで失敗したら配送しない(チェーン巻き戻し=鍵再利用を防ぐ)。
    let rb: [u8; 8] = kamelio_crypto::rng::random_bytes();
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    with_app_data(&state, |d| {
        d.group_messages.push(StoredGroupMessage {
            id: hex_encode(&rb),
            group_hex: group_hex.trim().to_string(),
            sender_hex: self_hex,
            body: body.trim().to_string(),
            at: now,
        });
        if d.group_messages.len() > MAX_MESSAGES {
            let drop = d.group_messages.len() - MAX_MESSAGES;
            d.group_messages.drain(..drop);
        }
    })?;
    persist_vault(&state)?;

    // 4. 永続化に成功したので配送する。
    let expires = now + 30 * 86400;
    let mut delivered = 0usize;
    for (dests, blob) in &prepared {
        delivered += deposit_to_dests(&state, dests, blob, expires);
    }
    if members.is_empty() {
        // 自分だけのグループでは配送先がなくて正常。
        return Ok(());
    }
    if delivered == 0 {
        return Err("メッセージは保存しましたが、どのメンバーにも届けられませんでした".into());
    }
    Ok(())
}

#[derive(Serialize)]
pub struct GroupMessageInfo {
    pub id: String,
    pub sender: String,
    pub body: String,
    pub at: u64,
}

#[tauri::command]
pub fn get_group_messages(group_hex: String, state: tauri::State<AppState>) -> Vec<GroupMessageInfo> {
    state
        .app_data
        .lock()
        .map(|d| {
            d.group_messages
                .iter()
                .filter(|m| m.group_hex == group_hex)
                .map(|m| GroupMessageInfo {
                    id: m.id.clone(),
                    sender: m.sender_hex.clone(),
                    body: m.body.clone(),
                    at: m.at,
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tauri::command(async)]
pub fn send_dm(
    account_hex: String,
    body: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    if body.trim().is_empty() {
        return Err("empty message".into());
    }
    if body.len() > 8192 {
        return Err("message too long".into());
    }
    let own = own_node_addrs(&state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    // 1. ピアを再発見する(新しいバンドルで最新のプレキーを使い、
    //    配送先も最新のものを得る)。
    let now = now();
    let jobs = discover_peer_devices(&state, &nodes, &account, now)?;

    // 2. 全端末ぶん暗号化する(この時点ではまだネットワークへ送らない)。
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    with_client(&state, |c| {
        for job in &jobs {
            let blob = c
                .send_text(&job.peer, body.trim(), now)
                .map_err(|_| "encrypt failed".to_string())?;
            prepared.push((job.dests.clone(), blob));
        }
        Ok(())
    })?;

    // 3. 送信記録をアプリデータに入れてから、まとめて永続化する。
    //    ここで失敗したら預け入れはしない(鍵の再利用を防ぐ)。
    let rb: [u8; 8] = kamelio_crypto::rng::random_bytes();
    let msg_id = hex_encode(&rb);
    with_app_data(&state, |d| {
        d.messages.push(StoredMessage {
            id: msg_id.clone(),
            peer_hex: account_hex.trim().to_string(),
            from_me: true,
            body: body.trim().to_string(),
            at: now,
        });
        if d.messages.len() > MAX_MESSAGES {
            let drop = d.messages.len() - MAX_MESSAGES;
            d.messages.drain(..drop);
        }
    })?;
    persist_vault(&state)?;

    // 4. 永続化に成功したので預け入れる。各暗号文は対応する端末の
    //    配送先すべてへ(冗長配送、§7.2)。失敗しても状態は安全。
    let expires = now + 30 * 86400;
    let mut delivered = 0usize;
    for (dests, blob) in &prepared {
        for dest in dests {
            let addr = String::from_utf8_lossy(&dest.node_id).to_string();
            if let Ok(mut conn) = connect_node(&state, &addr) {
                if conn.deposit(&dest.mailbox_id, blob, expires).is_ok() {
                    delivered += 1;
                }
            }
        }
    }
    if delivered == 0 {
        return Err("メッセージは保存しましたが、どの配送先にも届けられませんでした。相手のノードが落ちている可能性があります".into());
    }
    Ok(())
}

#[derive(Serialize)]
pub struct PollResult {
    pub received: usize,
    pub errors: usize,
}

/// 全ノードの自分のメールボックスを巡回し、新着を復号して記録する。
///
/// 永続化規律(受信側): 取得 → 復号・記録 → Vault 永続化 → ack。
/// ack は永続化の成功後にだけ送る(先に消すとクラッシュでメッセージが失われる)。
#[tauri::command(async)]
pub fn poll_messages(
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<PollResult, String> {
    // ピア交換によるノード自動発見(間隔は内部で制限)。失敗しても
    // ポーリング本体には影響させない。
    discover_nodes_maybe(&app, &state);
    // 期限切れ前の自動再公開(間隔は内部で制限。失敗してもポーリングは続ける)。
    republish_maybe(&app, &state);
    let own = own_node_addrs(&state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    if nodes.is_empty() {
        return Ok(PollResult {
            received: 0,
            errors: 0,
        });
    }

    // 1. 全ノードからエンベロープを取得する(ack はまだしない)。
    struct Fetched {
        addr: String,
        mbox: Vec<u8>,
        ids: Vec<[u8; 32]>,
        blobs: Vec<Vec<u8>>,
    }
    let mut fetched: Vec<Fetched> = Vec::new();
    {
        let c = state.client.lock().map_err(|_| "lock poisoned")?;
        let client = c.as_ref().ok_or("locked")?;
        let master = client.account().device().mailbox_master();
        for addr in &nodes {
            let r = (|| -> Result<Fetched, String> {
                let node_id = addr.as_bytes();
                let mbox = mailbox_id_for(master, node_id).to_vec();
                let mut conn = connect_node(&state, addr)?;
                let read_cap = mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Read)
                    .map_err(|_| "capability".to_string())?;
                let (ch, exp) = conn.challenge().map_err(|_| "challenge failed".to_string())?;
                let proof = mailbox::prove(&read_cap, &mbox, &mailbox::ProofRequest::Read, &ch, exp);
                let envs = conn
                    .fetch(&mbox, &proof, &ch, exp)
                    .map_err(|_| "fetch failed".to_string())?;
                let mut ids = Vec::new();
                let mut blobs = Vec::new();
                for (id, blob) in envs {
                    if id.len() == 32 {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(&id);
                        ids.push(a);
                        blobs.push(blob);
                    }
                }
                Ok(Fetched {
                    addr: addr.clone(),
                    mbox,
                    ids,
                    blobs,
                })
            })();
            if let Ok(f) = r {
                fetched.push(f);
            }
        }
    }

    // 2. 復号して記録する。重複・リプレイは冗長配送では正常なので読み飛ばす。
    let now = now();
    let mut new_count = 0usize;
    let mut err_count = 0usize;
    for f in &fetched {
        for blob in &f.blobs {
            let outcome = with_client(&state, |c| {
                c.receive(blob, now).map_err(|e| format!("{e:?}"))
            });
            match outcome {
                Ok(events) => {
                    for ev in events {
                        // グループ制御(配布)とペイロードを先に処理する
                        // (どちらも本文は空。状態の進行は後でまとめて永続化される)。
                        if let Some(gc) = &ev.message.content.group_control {
                            let evt = with_client(&state, |c| {
                                Ok(c.handle_group_control_for_session(&ev.peer_key, gc))
                            })?;
                            // 招待されたら自分のシード配布が必要(後で処理する)。
                            if let kamelio_client::GroupEvent::Invited { group_id } = evt {
                                let ghex = hex_encode(&group_id);
                                with_app_data(&state, |d| {
                                    if !d.pending_seed_groups.contains(&ghex) {
                                        d.pending_seed_groups.push(ghex);
                                    }
                                })?;
                            }
                        }
                        if let Some(gp) = &ev.message.content.group_payload {
                            let evt = with_client(&state, |c| Ok(c.handle_group_payload(gp)))?;
                            if let kamelio_client::GroupEvent::Message {
                                group_id,
                                sender,
                                body,
                            } = evt
                            {
                                if let Ok(text) = String::from_utf8(body) {
                                    let rb: [u8; 8] = kamelio_crypto::rng::random_bytes();
                                    with_app_data(&state, |d| {
                                        d.group_messages.push(StoredGroupMessage {
                                            id: hex_encode(&rb),
                                            group_hex: hex_encode(&group_id),
                                            sender_hex: hex_encode(&sender),
                                            body: text,
                                            at: ev.message.content.created_at,
                                        });
                                        if d.group_messages.len() > MAX_MESSAGES {
                                            let drop = d.group_messages.len() - MAX_MESSAGES;
                                            d.group_messages.drain(..drop);
                                        }
                                    })?;
                                }
                            }
                        }
                        if ev.message.duplicate || ev.message.content.body.is_empty() {
                            continue;
                        }
                        // 帰属: セッションの相手検証鍵を連絡先の端末鍵と照合する。
                        let peer_hex = with_client(&state, |c| {
                            Ok(c.session_peer_vk(&ev.peer_key).map(|v| hex_encode(&v)))
                        })?
                        .map(|vk_hex| {
                            state
                                .app_data
                                .lock()
                                .ok()
                                .and_then(|d| {
                                    d.contacts
                                        .iter()
                                        .find(|c| c.devices.iter().any(|dev| dev.vk_hex == vk_hex))
                                        .map(|c| c.account_hex.clone())
                                })
                                // 未知の相手は検証鍵の短縮で仮帰属する。
                                .unwrap_or_else(|| format!("unknown:{}", &vk_hex[..16.min(vk_hex.len())]))
                        })
                        .unwrap_or_else(|| "unknown".to_string());
                        let id = hex_encode(&ev.message.content.msg_id[..8]);
                        with_app_data(&state, |d| {
                            // 同じ msg_id の二重記録はしない(冗長配送・再ポーリング)。
                            if !d.messages.iter().any(|m| m.id == id) {
                                d.messages.push(StoredMessage {
                                    id,
                                    peer_hex,
                                    from_me: false,
                                    body: ev.message.content.body.clone(),
                                    at: ev.message.content.created_at,
                                });
                                if d.messages.len() > MAX_MESSAGES {
                                    let drop = d.messages.len() - MAX_MESSAGES;
                                    d.messages.drain(..drop);
                                }
                                new_count += 1;
                            }
                        })?;
                    }
                }
                Err(e) => {
                    // リプレイ・重複は冗長配送では正常(黙って落とす)。
                    if !(e.contains("SessionReplay") || e.contains("DuplicateMessage")) {
                        err_count += 1;
                    }
                }
            }
        }
    }

    // 3. 復号後の状態を永続化する。ここで失敗したら ack しない
    //    (メッセージはノードに残り、次回また取得できる。重複は検出される)。
    persist_vault(&state)?;

    // 4. 永続化できたので ack してノードから消す。
    for f in &fetched {
        if f.ids.is_empty() {
            continue;
        }
        let r = (|| -> Result<(), String> {
            let c = state.client.lock().map_err(|_| "lock poisoned")?;
            let client = c.as_ref().ok_or("locked")?;
            let master = client.account().device().mailbox_master();
            let node_id = f.addr.as_bytes();
            let ack_cap = mailbox::derive_capability(master, node_id, &f.mbox, MailboxOp::Ack)
                .map_err(|_| "capability".to_string())?;
            let mut conn = connect_node(&state, &f.addr)?;
            let (ch, exp) = conn.challenge().map_err(|_| "challenge failed".to_string())?;
            let proof = mailbox::prove(&ack_cap, &f.mbox, &mailbox::ProofRequest::Ack(&f.ids), &ch, exp);
            conn.ack(&f.mbox, &f.ids, &proof, &ch, exp)
                .map_err(|_| "ack failed".to_string())?;
            Ok(())
        })();
        if r.is_err() {
            err_count += 1;
        }
    }

    // 5. 招待されたグループへの自分のシード配布(重い発見を伴うので末尾で)。
    process_pending_seed_distributions(&state);

    Ok(PollResult {
        received: new_count,
        errors: err_count,
    })
}

#[derive(Serialize)]
pub struct MessageInfo {
    pub id: String,
    pub peer: String,
    pub from_me: bool,
    pub body: String,
    pub at: u64,
}

#[tauri::command]
pub fn get_conversation(account_hex: String, state: tauri::State<AppState>) -> Vec<MessageInfo> {
    state
        .app_data
        .lock()
        .map(|d| {
            d.messages
                .iter()
                .filter(|m| m.peer_hex == account_hex)
                .map(|m| MessageInfo {
                    id: m.id.clone(),
                    peer: m.peer_hex.clone(),
                    from_me: m.from_me,
                    body: m.body.clone(),
                    at: m.at,
                })
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Serialize)]
pub struct ConversationSummary {
    pub peer: String,
    pub name: String,
    pub last_body: String,
    pub last_at: u64,
}

#[tauri::command]
pub fn list_conversations(state: tauri::State<AppState>) -> Vec<ConversationSummary> {
    state
        .app_data
        .lock()
        .map(|d| {
            let mut out: Vec<ConversationSummary> = Vec::new();
            for c in &d.contacts {
                let mut msgs: Vec<&StoredMessage> = d
                    .messages
                    .iter()
                    .filter(|m| m.peer_hex == c.account_hex)
                    .collect();
                msgs.sort_by_key(|m| m.at);
                let (last_body, last_at) = msgs
                    .last()
                    .map(|m| (m.body.clone(), m.at))
                    .unwrap_or_default();
                out.push(ConversationSummary {
                    peer: c.account_hex.clone(),
                    name: c.display_name.clone(),
                    last_body,
                    last_at,
                });
            }
            out.sort_by_key(|c| std::cmp::Reverse(c.last_at));
            out
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// 公開投稿
// ---------------------------------------------------------------------------

/// 公開投稿を発行する。永続化規律: チェーン更新 → Vault 永続化 → 配布。
/// (投稿は前ハッシュつきの連鎖なので、配布後に巻き戻ると連鎖が分岐する)
#[tauri::command(async)]
pub fn publish_post_cmd(content: String, state: tauri::State<AppState>) -> Result<(), String> {
    let body = content.trim();
    if body.is_empty() {
        return Err("empty post".into());
    }
    if body.len() > 4096 {
        return Err("post too long".into());
    }
    let own = own_node_addrs(&state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    let now = now();
    let mut seq = 0u64;
    let post_bytes = with_client(&state, |c| {
        let bytes = c
            .publish_post(body, "public", now)
            .map_err(|_| "post build failed".to_string())?;
        // キーは確定後の連番(= この投稿の device_sequence + 1)。既に公開済みの
        // 投稿と衝突しないよう、この取り決めは変えないこと(refresh_own_posts 参照)。
        seq = c.feed_sequence().0;
        Ok(bytes)
    })?;
    // 連鎖状態を先に永続化する。失敗したら配布しない。
    persist_vault(&state)?;

    let account = with_client(&state, |c| Ok(c.account().account_id()))?;
    let device = with_client(&state, |c| Ok(c.account().device().device_id()))?;
    let expires = now + 30 * 86400;
    let mut distributed = 0usize;
    for addr in &nodes {
        if let Ok(mut conn) = connect_node(&state, addr) {
            if Client::distribute_post(&mut conn, &account, &device, seq, &post_bytes, expires).is_ok() {
                distributed += 1;
            }
        }
    }
    if distributed == 0 {
        return Err("投稿は保存しましたが、どのノードにも配布できませんでした".into());
    }
    Ok(())
}

#[derive(Serialize)]
pub struct PostInfo {
    pub id: String,
    pub author: String,
    pub author_name: String,
    pub body: String,
    pub at: u64,
    pub from_me: bool,
}

/// タイムラインを取得する: 自分と連絡先の公開投稿をノードから集め、
/// FeedVerifier で連鎖・署名・端末有効性を検証したものだけを返す。
#[tauri::command(async)]
pub fn fetch_timeline(state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    let own = own_node_addrs(&state);
    let (nodes, mut authors) = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        let mut a: Vec<(String, String)> = d
            .contacts
            .iter()
            .map(|c| (c.account_hex.clone(), c.display_name.clone()))
            .collect();
        a.sort();
        a.dedup();
        (effective_nodes(&d, &own), a)
    };
    // 自分もタイムラインに載せる。
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    if !authors.iter().any(|(h, _)| *h == self_hex) {
        authors.push((self_hex.clone(), "あなた".to_string()));
    }
    if nodes.is_empty() {
        return Ok(Vec::new());
    }
    let now = now();

    // 著者ごとの取得を scoped スレッドで並行する。各接続は Tor 経由だと
    // 秒単位かかりうるため、著者数 × ノード数を逐次で回すとタイムライン
    // 表示が実用にならない。スレッド数は上限を設け、著者を分けて持つ。
    const TIMELINE_THREADS: usize = 6;
    let nthreads = TIMELINE_THREADS.min(authors.len().max(1));
    let mut chunks: Vec<Vec<(String, String)>> = (0..nthreads).map(|_| Vec::new()).collect();
    for (i, a) in authors.into_iter().enumerate() {
        chunks[i % nthreads].push(a);
    }
    let state_ref: &AppState = &state;
    let mut per_thread: Vec<Vec<PostInfo>> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in chunks.into_iter().filter(|c| !c.is_empty()) {
            let nodes_ref = &nodes;
            let self_ref = &self_hex;
            handles.push(scope.spawn(move || {
                let mut out = Vec::new();
                for (author_hex, name) in &chunk {
                    out.extend(fetch_author_posts(
                        state_ref, nodes_ref, author_hex, name, self_ref, now,
                    ));
                }
                out
            }));
        }
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });

    // マージして重複を潰し、新しい順に並べる。
    let mut seen_ids = std::collections::HashSet::new();
    let mut out: Vec<PostInfo> = Vec::new();
    for batch in per_thread.drain(..) {
        for p in batch {
            if seen_ids.insert(p.id.clone()) {
                out.push(p);
            }
        }
    }
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    out.truncate(200);
    Ok(out)
}

/// 端末リスト(端末鍵ごと)と投稿オブジェクトの取得結果。
type DeviceEntriesAndPosts = (
    Vec<(Vec<u8>, kamelio_core::objects::DeviceList)>,
    PostObjects,
);

/// 1 人の著者の投稿を、検証して返す。ノードは順に試し、投稿が見つかった
/// 時点で打ち切る(簡易)。端末リストと投稿の取得は同じ接続で行う
/// (Tor では接続確立が高コストなため)。
fn fetch_author_posts(
    state: &AppState,
    nodes: &[String],
    author_hex: &str,
    name: &str,
    self_hex: &str,
    now: u64,
) -> Vec<PostInfo> {
    use kamelio_client::feed::{FeedVerifier, PostVerdict};
    use kamelio_core::objects::{PublicPost, SignedObject};

    let Some(account) = hex_to_account(author_hex) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for addr in nodes {
        // 1 本の接続で端末リストの発見と投稿の取得を済ませる。
        let fetched = (|| -> Option<DeviceEntriesAndPosts> {
            let mut conn = connect_node(state, addr).ok()?;
            let entries: Vec<(Vec<u8>, kamelio_core::objects::DeviceList)> =
                with_client(state, |c| {
                    let found = c
                        .fetch_device_list_by_account(&mut conn, &account)
                        .map_err(|_| "discovery failed".to_string())?;
                    let Some((list, _root)) = found else {
                        return Err("no device list".to_string());
                    };
                    Ok(list
                        .devices
                        .iter()
                        .map(|d| (d.verify_key.clone(), list.clone()))
                        .collect())
                })
                .ok()?;
            let objs = Client::fetch_post_objects(&mut conn, &account).ok()?;
            Some((entries, objs))
        })();
        let Some((entries, objs)) = fetched else { continue };
        if objs.is_empty() {
            continue;
        }
        for (_key, _ver, obj_bytes) in &objs {
            let Ok(obj) = SignedObject::<PublicPost>::decode_envelope(obj_bytes) else {
                continue;
            };
            let pid = hex_encode(&obj.payload.post_id);
            // 投稿の署名端末に対応する端末鍵で検証する。
            let mut valid = false;
            for (vk_bytes, list) in &entries {
                let Ok(vk) = HybridVerifyingKey::from_bytes(vk_bytes) else {
                    continue;
                };
                let mut verifier = FeedVerifier::new();
                verifier.update_device_list(list.clone());
                if matches!(verifier.verify(&obj, &vk, now), PostVerdict::Valid) {
                    valid = true;
                    break;
                }
            }
            if valid {
                out.push(PostInfo {
                    id: pid,
                    author: author_hex.to_string(),
                    author_name: if author_hex == self_hex {
                        "あなた".to_string()
                    } else {
                        name.to_string()
                    },
                    body: obj.payload.content.clone(),
                    at: obj.payload.created_at,
                    from_me: author_hex == self_hex,
                });
            }
        }
        // 1 つのノードで取得できたら他のノードは見ない(簡易)。
        break;
    }
    out
}

/// 相互検証コード(§14)を計算する。連絡先の最初の端末とのペアで導出する。
///
/// 相手と会うか通話しながら、12 組すべてが一致することを確認する。
/// 一致すれば、その端末との間に中間者がいないことが確認できる。
/// 複数端末がある相手は端末ごとにコードが異なる(現状は最初の端末)。
#[tauri::command]
pub fn verification_code_cmd(
    account_hex: String,
    state: tauri::State<AppState>,
) -> Result<Vec<String>, String> {
    let peer_account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    // 連絡先の端末鍵を取得する。
    let peer_vk_hex = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        d.contacts
            .iter()
            .find(|c| c.account_hex == account_hex.trim())
            .and_then(|c| c.devices.first())
            .map(|dev| dev.vk_hex.clone())
            .ok_or("連絡先にありません。先に追加してください")?
    };
    let peer_vk = hex_decode(&peer_vk_hex).ok_or("bad contact key")?;
    let (own_account, own_vk) = with_client(&state, |c| {
        Ok((
            c.account().account_id(),
            c.account().device().verifying_key().to_bytes(),
        ))
    })?;
    // コンタクト検証のナンスは固定。ナンスは端末リンク(§18)のセッション
    // 束縛用で、鍵そのものが入力なので中間者はコードを一致させられない。
    let code = kamelio_core::verify::verification_code(
        &own_account,
        &own_vk,
        &peer_account,
        &peer_vk,
        b"kamelio-contact-verify-v1",
    );
    Ok(code.split(' ').map(str::to_string).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_app_data() -> AppData {
        let mut d = AppData::new();
        d.nodes = vec!["127.0.0.1:9393".to_string(), "example.onion:9393".to_string()];
        d.contacts.push(Contact {
            account_hex: hex_encode(&[7u8; 32]),
            display_name: "テスト相手".to_string(),
            devices: vec![ContactDevice {
                device_id_hex: hex_encode(&[1u8; 16]),
                vk_hex: hex_encode(&[2u8; 64]),
            }],
        });
        d.messages.push(StoredMessage {
            id: "abcd".to_string(),
            peer_hex: hex_encode(&[7u8; 32]),
            from_me: true,
            body: "こんにちは".to_string(),
            at: 12345,
        });
        d
    }

    #[test]
    fn republish_fields_roundtrip() {
        let mut d = AppData::new();
        d.profile_name = "なまえ".to_string();
        d.profile_bio = "自己紹介".to_string();
        d.last_identity_publish = 1_700_000_000;
        d.last_post_refresh = 1_700_000_123;
        let back = app_data_from_cbor(&app_data_to_cbor(&d));
        assert_eq!(back.profile_name, "なまえ");
        assert_eq!(back.profile_bio, "自己紹介");
        assert_eq!(back.last_identity_publish, 1_700_000_000);
        assert_eq!(back.last_post_refresh, 1_700_000_123);
        // 旧形式(フィールドなし)は未公開扱い。
        let old = app_data_from_cbor(&app_data_to_cbor(&AppData::new()));
        assert!(old.profile_name.is_empty());
        assert_eq!(old.last_identity_publish, 0);
    }

    #[test]
    fn own_node_is_never_an_effective_node() {
        let mut d = AppData::new();
        let own_addr = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvw.onion:9393";
        d.nodes = vec!["127.0.0.1:9393".to_string()];
        d.discovered_nodes = vec![
            own_addr.to_uppercase(), // 大文字小文字の違いでもすり抜けない
            "peer.onion:9393".to_string(),
        ];
        let own = vec![own_addr.to_string()];
        let eff = effective_nodes(&d, &own);
        assert_eq!(eff, vec!["127.0.0.1:9393".to_string(), "peer.onion:9393".to_string()]);
        // 手動設定に入れても除外される(配送先として公開させない)。
        d.nodes.push(own_addr.to_string());
        assert!(!effective_nodes(&d, &own).iter().any(|a| is_own_node(a, &own)));
        // 自分のノードがなければ従来どおり。
        assert_eq!(effective_nodes(&d, &[]).len(), 4);
    }

    #[test]
    fn app_data_roundtrip() {
        let d = sample_app_data();
        let bytes = app_data_to_cbor(&d);
        let back = app_data_from_cbor(&bytes);
        assert_eq!(back.nodes, d.nodes);
        assert_eq!(back.contacts.len(), 1);
        assert_eq!(back.contacts[0].display_name, "テスト相手");
        assert_eq!(back.contacts[0].devices.len(), 1);
        assert_eq!(back.messages.len(), 1);
        assert_eq!(back.messages[0].body, "こんにちは");
        assert!(back.messages[0].from_me);
    }

    #[test]
    fn envelope_roundtrip() {
        let d = sample_app_data();
        let client = b"fake-client-snapshot";
        let app = app_data_to_cbor(&d);
        let env = wrap_envelope(client, &app);
        let (c, a) = unwrap_envelope(&env).unwrap();
        assert_eq!(c, client);
        assert_eq!(a.nodes, d.nodes);
        assert_eq!(a.messages.len(), 1);
    }

    #[test]
    fn legacy_envelope_is_bare_snapshot() {
        // 旧形式: クライアントスナップショット(CBOR マップ)が直接入っている。
        // 先頭がマップのペイロードはクライアントとして返し、アプリデータは空。
        use kamelio_cbor::Value;
        let legacy = kamelio_cbor::encode(&Value::map(vec![("entropy", Value::bytes(vec![1u8; 32]))])).unwrap();
        let (c, a) = unwrap_envelope(&legacy).unwrap();
        assert_eq!(c, legacy);
        assert!(a.nodes.is_empty());
        assert!(a.contacts.is_empty());
    }

    #[test]
    fn comm_mode_roundtrip() {
        let mut d = AppData::new();
        d.comm_mode = CommMode::Strict;
        let bytes = app_data_to_cbor(&d);
        let back = app_data_from_cbor(&bytes);
        assert_eq!(back.comm_mode, CommMode::Strict);
        // モード情報がない古いデータは standard に落ちる。
        let d2 = AppData::new();
        let bytes2 = app_data_to_cbor(&d2);
        let back2 = app_data_from_cbor(&bytes2);
        assert_eq!(back2.comm_mode, CommMode::Standard);
    }

    #[test]
    fn hex_validation() {
        assert!(hex_to_account(&hex_encode(&[0u8; 32])).is_some());
        assert!(hex_to_account("zzzz").is_none());
        assert!(hex_to_account("abcd").is_none()); // 32 バイトでない
        assert!(hex_decode("abc").is_none()); // 奇数長
    }

    #[test]
    fn corrupt_app_data_does_not_panic() {
        // 壊れたバイト列・型違いの値でもパニックせず空に落ちる。
        let _ = app_data_from_cbor(&[0xff, 0x00, 0x01]);
        let _ = app_data_from_cbor(&[]);
        use kamelio_cbor::Value;
        let wrong_type = kamelio_cbor::encode(&Value::Uint(42)).unwrap();
        let out = app_data_from_cbor(&wrong_type);
        assert!(out.nodes.is_empty());
    }
}
