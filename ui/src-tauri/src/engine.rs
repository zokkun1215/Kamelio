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
        }
    }
}

/// 自動発見ノードの保持上限。
const MAX_DISCOVERED: usize = 32;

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

/// 手動 + 自動発見の実効ノード一覧(重複なし、上限つき)。
///
/// 巡回は逐次接続なので、アクティブに使う数は現実的な上限に絞る。
/// 手動設定を優先し、発見分はその後ろに並ぶ(発見リスト自体は
/// 予備として多めに保持する)。
const MAX_EFFECTIVE: usize = 16;
fn effective_nodes(d: &AppData) -> Vec<String> {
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
        if !out.contains(a) {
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
    out.discovered_nodes.retain(|a| valid_node_addr(a));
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
fn register_mailbox(state: &AppState, client: &Client, addr: &str) -> Result<Vec<u8>, String> {
    let master = client.account().device().mailbox_master();
    let node_id = addr.as_bytes();
    let mbox = mailbox_id_for(master, node_id).to_vec();
    let mut conn = connect_node(state, addr)?;
    let read = *mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Read)
        .map_err(|_| "capability".to_string())?;
    let ack = *mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Ack)
        .map_err(|_| "capability".to_string())?;
    let delete = *mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Delete)
        .map_err(|_| "capability".to_string())?;
    conn.register(&mbox, &read, &ack, &delete)
        .map_err(|_| "register failed".to_string())?;
    Ok(mbox)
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
    // メールボックス登録はクライアントの読み取りだけでできる。
    let mut first_err: Option<String> = None;
    {
        let c = state.client.lock().map_err(|_| "lock poisoned")?;
        let client = c.as_ref().ok_or("locked")?;
        for addr in &nodes {
            if let Err(e) = register_mailbox(&state, client, addr) {
                if first_err.is_none() {
                    first_err = Some(format!("{addr}: {e}"));
                }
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
fn discover_nodes_maybe(state: &AppState) {
    let now = now();
    let last = LAST_DISCOVERY.load(std::sync::atomic::Ordering::Relaxed);
    if now.saturating_sub(last) < DISCOVERY_INTERVAL {
        return;
    }
    // 同時走行を防ぐため先に時刻を進める(失敗しても次は間隔後)。
    LAST_DISCOVERY.store(now, std::sync::atomic::Ordering::Relaxed);

    let known = state
        .app_data
        .lock()
        .map(|d| effective_nodes(&d))
        .unwrap_or_default();
    let mut candidates: Vec<String> = Vec::new();

    // ノードホスティング: 有効なら起動し、自分のアドレスを
    // Tor 分離回路で告知する(通常の告知経路とは分離 — clearnet だと
    // ホスト IP と onion アドレスが結びついて匿名性が崩れる)。
    ensure_node_hosting(state);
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
        if !valid_node_addr(&cand) || known.contains(&cand) || live.contains(&cand) {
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

/// ノードホスティングが有効なら、オニオンサービスを起動する(冪等)。
///
/// 起動は共有の Tor ランタイム上で行い、受付ループはランタイム内の
/// タスクとして自律的に動き続ける。v1 では停止はアプリ終了時のみ
/// (トグルを切っても実行中のサービスは止まらず、次回起動時から反映)。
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
    // Tor ランタイムを確保(接続経路と共有。遅延ブートストラップ)。
    let mut guard = match state.tor.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    if guard.is_none() {
        match kamelio_tor::tor::TorRuntime::bootstrap() {
            Ok(rt) => *guard = Some(rt),
            Err(_) => return,
        }
    }
    let rt = match guard.as_ref() {
        Some(r) => r,
        None => return,
    };
    // メールボックスノードを立て、オニオンサービスの受付に接続する。
    // ノードの状態はインメモリ(CLI ノードと同じ)。ニックネームは
    // インストール単位で一意な固定値 — arti のキーストアに鍵が保持
    // されるため、再起動後も同じアドレスになる。
    let node = kamelio_delivery::MailboxNode::new();
    let server = kamelio_net::server::NodeServer::new(node);
    if let Ok(addr) = rt.launch_onion_service("kamelio-app-node", move |stream| {
        let _ = server.handle_stream(kamelio_net::NoTimeout(stream));
    }) {
        let onion = format!("{addr}:9393");
        if let Ok(mut h) = state.hosting_onion.lock() {
            *h = Some(onion);
        }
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

#[derive(serde::Serialize)]
pub struct NodeHostingInfo {
    pub enabled: bool,
    /// 起動済みなら onion アドレス(ポートつき)。未起動なら None。
    pub onion_addr: Option<String>,
}

#[tauri::command(async)]
pub fn get_node_hosting(state: tauri::State<crate::AppState>) -> NodeHostingInfo {
    let enabled = state.app_data.lock().map(|d| d.node_hosting).unwrap_or(false);
    let onion_addr = state.hosting_onion.lock().ok().and_then(|h| h.clone());
    NodeHostingInfo { enabled, onion_addr }
}

#[tauri::command(async)]
pub fn set_node_hosting(
    enabled: bool,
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
    // 有効化は即座に反映する(無効化は次回起動から — 実行中の
    // サービスを止める仕組みは v1 では持たない)。
    if enabled {
        ensure_node_hosting(&state);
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
    if display_name.trim().is_empty() {
        return Err("display name required".into());
    }
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    // 1. 版の計算: 到達できる全ノードの現行版を観測して最大を取り、
    //    ローカル記録と大きい方に +1(§17。ノード間の版の偏りでも単調性を保つ)。
    let now = now();
    let mut observed: Option<u64> = None;
    let own_aid = with_client(&state, |c| Ok(c.account().account_id()))?;
    let own_rvk = with_client(&state, |c| Ok(c.account().root().verifying_key()))?;
    for addr in &nodes {
        if let Ok(mut conn) = connect_node(&state, addr) {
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
    let profile_version = with_client(&state, |c| {
        c.ensure_prekey_stock(5, 5)
            .map_err(|_| "prekey replenish failed".to_string())?;
        c.advance_profile_version(observed)
            .map_err(|_| "profile version overflow".to_string())
    })?;
    let (dl_version, bundle_epoch) = with_app_data(&state, |d| {
        d.device_list_version = d.device_list_version.saturating_add(1);
        d.bundle_epoch = d.bundle_epoch.saturating_add(1);
        (d.device_list_version, d.bundle_epoch)
    })?;
    persist_vault(&state)?;

    let expires = now + 30 * 86400;
    let mut published = 0usize;
    let mut first_err: Option<String> = None;
    // 公開の前に、到達できる全ノードでメールボックス登録を保証する(冪等)。
    {
        let c = state.client.lock().map_err(|_| "lock poisoned")?;
        if let Some(client) = c.as_ref() {
            for addr in &nodes {
                let _ = register_mailbox(&state, client, addr);
            }
        }
    }
    for addr in &nodes {
        let r = (|| -> Result<(), String> {
            let mut conn = connect_node(&state, addr)?;
            with_client(&state, |c| {
                c.publish_root_key(&mut conn, now, expires)
                    .map_err(|_| "root key publish failed".to_string())?;
                c.publish_device_list(&mut conn, dl_version, now, 14 * 86400, expires)
                    .map_err(|_| "device list publish failed".to_string())?;
                let destinations = own_destinations(c, &nodes);
                c.publish_profile_with_destinations(
                    &mut conn,
                    display_name.trim(),
                    bio.trim(),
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
    Ok(())
}

/// アカウント ID からピアを発見し、連絡先に追加する。
/// ルート鍵 → 端末リスト → プロフィールの順に検証しながら取得する(§7.2)。
#[tauri::command(async)]
pub fn add_contact(account_hex: String, state: tauri::State<AppState>) -> Result<(), String> {
    let account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d))?;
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
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    // 1. ピアを再発見する(新しいバンドルで最新のプレキーを使い、
    //    配送先も最新のものを得る)。
    let now = now();
    let mut jobs: Vec<(PeerDevice, Vec<Destination>)> = Vec::new();
    let mut discovery_err = String::new();
    'outer: for addr in &nodes {
        let r = (|| -> Result<(), String> {
            let mut conn = connect_node(&state, addr)?;
            let discovered = with_client(&state, |c| {
                let mut out: Vec<(PeerDevice, Vec<Destination>)> = Vec::new();
                let list = match c
                    .fetch_device_list_by_account(&mut conn, &account)
                    .map_err(|_| "discovery failed".to_string())?
                {
                    Some((l, _root)) => l,
                    None => return Err("peer not found".to_string()),
                };
                let root_vk = match Client::fetch_root_key(&mut conn, &account)
                    .map_err(|_| "discovery failed".to_string())?
                {
                    Some(vk) => vk,
                    None => return Err("peer not found".to_string()),
                };
                let profile = Client::fetch_profile_full(&mut conn, &account, &root_vk)
                    .map_err(|_| "discovery failed".to_string())?
                    .ok_or("peer profile not found")?;
                for entry in &list.devices {
                    let vk = HybridVerifyingKey::from_bytes(&entry.verify_key)
                        .map_err(|_| "bad device key".to_string())?;
                    let Some(bundle) = Client::fetch_bundle(
                        &mut conn,
                        &account,
                        &entry.device_id,
                        &vk,
                        now,
                    )
                    .map_err(|_| "discovery failed".to_string())?
                    else {
                        continue;
                    };
                    let peer = PeerDevice {
                        account,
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
                    out.push((peer, dests));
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

    // 2. 全端末ぶん暗号化する(この時点ではまだネットワークへ送らない)。
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    with_client(&state, |c| {
        for (peer, dests) in &jobs {
            let blob = c
                .send_text(peer, body.trim(), now)
                .map_err(|_| "encrypt failed".to_string())?;
            prepared.push((dests.clone(), blob));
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
pub fn poll_messages(state: tauri::State<AppState>) -> Result<PollResult, String> {
    // ピア交換によるノード自動発見(間隔は内部で制限)。失敗しても
    // ポーリング本体には影響させない。
    discover_nodes_maybe(&state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d))?;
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
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    let now = now();
    let mut seq = 0u64;
    let post_bytes = with_client(&state, |c| {
        let bytes = c
            .publish_post(body, "public", now)
            .map_err(|_| "post build failed".to_string())?;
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
    use kamelio_client::feed::{FeedVerifier, PostVerdict};
    use kamelio_core::objects::{PublicPost, SignedObject};

    let (nodes, mut authors) = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        let mut a: Vec<(String, String)> = d
            .contacts
            .iter()
            .map(|c| (c.account_hex.clone(), c.display_name.clone()))
            .collect();
        a.sort();
        a.dedup();
        (effective_nodes(&d), a)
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
    let mut out: Vec<PostInfo> = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    for (author_hex, name) in &authors {
        let Some(account) = hex_to_account(author_hex) else {
            continue;
        };
        // 各ノードから取得して重複を潰す。検証は最初に見つかったノードで行う。
        for addr in &nodes {
            let fetched = (|| -> Result<PostObjects, String> {
                let mut conn = connect_node(&state, addr)?;
                Client::fetch_post_objects(&mut conn, &account)
                    .map_err(|_| "fetch failed".to_string())
            })();
            let Ok(objs) = fetched else { continue };
            if objs.is_empty() {
                continue;
            }
            // 検証には端末リストと端末鍵が必要(アカウント ID から発見)。
            let verified_entries = (|| -> Option<Vec<(Vec<u8>, kamelio_core::objects::DeviceList)>> {
                let mut conn = connect_node(&state, addr).ok()?;
                let res: Result<Vec<(Vec<u8>, kamelio_core::objects::DeviceList)>, String> =
                    with_client(&state, |c| {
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
                    });
                res.ok()
            })();
            let Some(entries) = verified_entries else { continue };
            for (_key, _ver, obj_bytes) in &objs {
                let Ok(obj) = SignedObject::<PublicPost>::decode_envelope(obj_bytes) else {
                    continue;
                };
                let pid = hex_encode(&obj.payload.post_id);
                if !seen_ids.insert(pid.clone()) {
                    continue;
                }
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
                        author: author_hex.clone(),
                        author_name: if *author_hex == self_hex {
                            "あなた".to_string()
                        } else {
                            name.clone()
                        },
                        body: obj.payload.content.clone(),
                        at: obj.payload.created_at,
                        from_me: *author_hex == self_hex,
                    });
                }
            }
            // 1 つのノードで取得できたら他のノードは見ない(簡易)。
            break;
        }
    }
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    out.truncate(200);
    Ok(out)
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
