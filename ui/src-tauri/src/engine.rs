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
use kamelio_net::NodeClient;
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
}

impl AppData {
    pub fn new() -> Self {
        AppData {
            nodes: Vec::new(),
            contacts: Vec::new(),
            messages: Vec::new(),
        }
    }
}

/// メッセージ履歴の上限(全体)。古いものから落とす。
const MAX_MESSAGES: usize = 2000;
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
    kamelio_cbor::encode(&Value::map(vec![
        ("nodes", nodes),
        ("contacts", contacts),
        ("messages", messages),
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

fn connect_node(addr: &str) -> Result<NodeClient<std::net::TcpStream>, String> {
    NodeClient::connect(addr).map_err(|_| "node unreachable".into())
}

/// 自分のメールボックスをノードに登録する(冪等)。
fn register_mailbox(client: &Client, addr: &str) -> Result<Vec<u8>, String> {
    let master = client.account().device().mailbox_master();
    let node_id = addr.as_bytes();
    let mbox = mailbox_id_for(master, node_id).to_vec();
    let mut conn = connect_node(addr)?;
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
fn own_destinations(client: &Client, nodes: &[String]) -> Vec<Destination> {
    let master = client.account().device().mailbox_master();
    let device_id = client.account().device().device_id();
    nodes
        .iter()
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
pub fn get_nodes(state: tauri::State<AppState>) -> Vec<String> {
    state
        .app_data
        .lock()
        .map(|d| d.nodes.clone())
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
            if let Err(e) = register_mailbox(client, addr) {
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
    let nodes = state.app_data.lock().map_err(|_| "lock poisoned")?.nodes.clone();
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    // 1. プレキー補充(状態変更) → 先に永続化。
    let replenished = with_client(&state, |c| {
        c.ensure_prekey_stock(5, 5).map_err(|_| "prekey replenish failed".into())
    })?;
    if replenished {
        persist_vault(&state)?;
    }

    let now = now();
    let expires = now + 30 * 86400;
    let mut published = 0usize;
    let mut first_err: Option<String> = None;
    for addr in &nodes {
        let r = (|| -> Result<(), String> {
            let mut conn = connect_node(addr)?;
            with_client(&state, |c| {
                c.publish_root_key(&mut conn, now, expires)
                    .map_err(|_| "root key publish failed".to_string())?;
                c.publish_device_list(&mut conn, 1, now, 14 * 86400, expires)
                    .map_err(|_| "device list publish failed".to_string())?;
                let destinations = own_destinations(c, std::slice::from_ref(addr));
                c.publish_profile_with_destinations(
                    &mut conn,
                    display_name.trim(),
                    bio.trim(),
                    destinations,
                    1,
                    now,
                    expires,
                )
                .map_err(|_| "profile publish failed".to_string())?;
                c.publish_bundle(&mut conn, 1, now, expires)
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
    let nodes = state.app_data.lock().map_err(|_| "lock poisoned")?.nodes.clone();
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    let mut found: Option<(String, Vec<ContactDevice>)> = None;
    let mut last_err = String::new();
    for addr in &nodes {
        let r = (|| -> Result<Option<(String, Vec<ContactDevice>)>, String> {
            let mut conn = connect_node(addr)?;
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
    let nodes = state.app_data.lock().map_err(|_| "lock poisoned")?.nodes.clone();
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
            let mut conn = connect_node(addr)?;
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
            if let Ok(mut conn) = connect_node(&addr) {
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
    let nodes = state.app_data.lock().map_err(|_| "lock poisoned")?.nodes.clone();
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
                let mut conn = connect_node(addr)?;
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
            let mut conn = connect_node(&f.addr)?;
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
