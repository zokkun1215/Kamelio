//! 音声スペース(招待制・E2EE)のルーム API と LiveKit 参加トークン発行。
//!
//! ノードはここで次だけを扱う:
//! - 招待制ルームの作成・終了・招待・参加トークン(LiveKit JWT)の発行
//! - 話者最大 5 人(ホスト含む)・リスナー最大 30 人の席管理
//! - ホスト端末が作った「端末鍵でラップ済みのルーム鍵」の預かりと配布
//!
//! **ルーム鍵そのものは受け取らない。** 預かるのはホスト端末が各参加端末の
//! X25519 + ML-KEM-1024 公開鍵へラップし、ホスト端末鍵で署名した暗号文だけ。
//! クライアントは受信したラップ文を検証済み端末リストで照合してから開く。
//! サーバーはルーム鍵を復号できず、HMAC 署名用の LiveKit API 秘密だけを持つ。
//!
//! 管理操作(招待・ローテーション・終了)はルーム作成時に一度だけ返す
//! `hostKey`(32 バイト乱数)で認証する。ノードはそのハッシュだけを保存する。
//! ルーム状態はメモリのみ(最大 12 時間で消える)。ノード再起動で消えるのは
//! MVP の受容。ルーム鍵の機密性はサーバー側の状態に依存しない。

use kamelio_crypto::mac::hmac_sha256;
use kamelio_crypto::rng::random_bytes;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use web_time::{SystemTime, UNIX_EPOCH};

/// 話者の最大数(ホストを含む)。
pub const MAX_SPEAKERS: usize = 5;
/// リスナーの最大数。
pub const MAX_LISTENERS: usize = 30;
/// ルームの寿命(作成から 12 時間)。
pub const ROOM_TTL_SECS: u64 = 12 * 60 * 60;
/// 同時に保持するルームの上限。
const MAX_ROOMS: usize = 64;
/// 1 リクエストの JSON 本文の上限。
const MAX_BODY_BYTES: usize = 1_900_000;
/// 1 アカウントあたりのラップ文の上限(端末数ぶん)。
const MAX_ENVELOPES_PER_ACCOUNT: usize = 16;
/// 1 回のローテーションで預かるラップ文の上限。
const MAX_ENVELOPES_PER_ROTATE: usize = 256;
/// ラップ文のアルゴリズム識別子。
pub const KEY_WRAP_ALG: &str = "x25519-mlkem1024-camellia256gcm-v1";

/// スペース API の設定。`api_secret` は LiveKit の API キー対の秘密。
#[derive(Clone)]
pub struct SpaceConfig {
    /// ブラウザが LiveKit へ接続する URL (`wss://...`)。ローカル検証では `ws://` も許す。
    pub ws_url: String,
    pub api_key: String,
    pub api_secret: String,
    /// 発行する LiveKit JWT の有効期間(秒)。
    pub token_ttl_secs: u64,
}

impl std::fmt::Debug for SpaceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceConfig")
            .field("ws_url", &self.ws_url)
            .field("api_key", &self.api_key)
            .field("api_secret", &"<redacted>")
            .field("token_ttl_secs", &self.token_ttl_secs)
            .finish()
    }
}

/// スペース API の本体。`HttpOptions` に `Arc<SpaceService>` として載せる。
pub struct SpaceService {
    config: SpaceConfig,
    rooms: Mutex<HashMap<String, Room>>,
}

impl SpaceService {
    /// ブラウザへ案内する LiveKit の WebSocket URL。
    pub fn ws_url(&self) -> &str {
        &self.config.ws_url
    }
}

impl std::fmt::Debug for SpaceService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceService")
            .field("config", &self.config)
            .field("rooms", &self.rooms.lock().map(|r| r.len()).unwrap_or(0))
            .finish()
    }
}

#[derive(Clone)]
struct Invite {
    token: String,
    account: String,
    role: String,
    name: String,
    created_at: u64,
}

#[derive(Clone)]
struct Member {
    token: String,
    id: String,
    identity: String,
    account: String,
    role: String,
    name: String,
    invite_token: Option<String>,
    joined_at: u64,
}

struct Room {
    id: String,
    title: String,
    host_account: String,
    host_name: String,
    host_key_hash: [u8; 32],
    created_at: u64,
    expires_at: u64,
    active: bool,
    epoch: u64,
    /// アカウント → 招待。同じアカウントへの再招待は上書き。
    invites: HashMap<String, Invite>,
    /// メンバートークン → 参加者。
    members: HashMap<String, Member>,
    /// ホスト参加者 ID(再参加で同じ identity を使う)。
    host_member_id: Option<String>,
    /// 現在世代のラップ文(アカウント → ラップ文配列)。
    key_envelopes: HashMap<String, Vec<Value>>,
}

impl Room {
    fn invite_count(&self, role: &str) -> usize {
        self.invites.values().filter(|i| i.role == role).count()
    }
    fn invite_by_token(&self, token: &str) -> Option<&Invite> {
        self.invites.values().find(|i| i.token == token)
    }
    fn member_by_invite<'a>(&'a self, token: &str) -> Option<&'a Member> {
        self.members
            .values()
            .find(|m| m.invite_token.as_deref() == Some(token))
    }
    fn member_by_id<'a>(&'a self, id: &str) -> Option<&'a Member> {
        self.members.values().find(|m| m.id == id)
    }
    fn public_view(&self) -> Value {
        json!({
            "id": self.id,
            "title": self.title,
            "hostName": self.host_name,
            "active": self.active,
            "epoch": self.epoch,
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
        })
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex<const N: usize>() -> String {
    hex_encode(&random_bytes::<N>())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str, expected_bytes: usize) -> Option<Vec<u8>> {
    if text.len() != expected_bytes * 2 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..expected_bytes)
        .map(|i| u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hash_host_key(host_key: &str) -> Option<[u8; 32]> {
    let bytes = hex_decode(&host_key.to_ascii_lowercase(), 32)?;
    Some(kamelio_crypto::hash::sha256(&bytes))
}

fn clean_text(value: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in value.trim().chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

fn valid_account(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|c| c.is_ascii_hexdigit())
}

fn valid_room_id(text: &str) -> bool {
    (8..=32).contains(&text.len()) && text.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn b64u_len(text: &str, expected_bytes: usize) -> bool {
    // 先にエンコード後の長さを確かめ、巨大な文字列をデコードさせない。
    let expected_b64 = (expected_bytes / 3) * 4
        + match expected_bytes % 3 {
            1 => 2,
            2 => 3,
            _ => 0,
        };
    if text.len() != expected_b64 {
        return false;
    }
    match kamelio_core::space::b64u_decode(text) {
        Some(b) => b.len() == expected_bytes,
        None => false,
    }
}

/// クライアントが作ったラップ文を、既知の項目だけの正準 JSON に直して検証する。
/// 暗号文の中身は検証しない(サーバーには鍵も端末秘密も無い)。形状・長さ・
/// ルーム/世代/送信者/受信者の束縛だけを厳格に確かめる。
fn normalize_envelope(
    value: &Value,
    room_id: &str,
    epoch: u64,
    host_account: &str,
    expected_account: Option<&str>,
) -> Result<Value, &'static str> {
    let obj = value.as_object().ok_or("envelope must be an object")?;
    if obj.get("v").and_then(Value::as_u64) != Some(1) {
        return Err("unsupported envelope version");
    }
    if obj.get("alg").and_then(Value::as_str) != Some(KEY_WRAP_ALG) {
        return Err("unsupported envelope algorithm");
    }
    if obj.get("room").and_then(Value::as_str) != Some(room_id) {
        return Err("envelope room mismatch");
    }
    if obj.get("epoch").and_then(Value::as_u64) != Some(epoch) {
        return Err("envelope epoch mismatch");
    }
    let sender = obj
        .get("sender")
        .and_then(Value::as_str)
        .filter(|s| valid_account(s))
        .ok_or("bad envelope sender")?;
    if sender != host_account {
        return Err("envelope sender is not the room host");
    }
    let account = obj
        .get("account")
        .and_then(Value::as_str)
        .filter(|s| valid_account(s))
        .ok_or("bad envelope account")?;
    if let Some(expected) = expected_account {
        if account != expected {
            return Err("envelope account mismatch");
        }
    }
    let device = obj
        .get("device")
        .and_then(Value::as_str)
        .filter(|s| hex_decode(s, 16).is_some())
        .ok_or("bad envelope device")?;
    let signer = obj
        .get("signer")
        .and_then(Value::as_str)
        .filter(|s| hex_decode(s, 16).is_some())
        .ok_or("bad envelope signer")?;
    let epk = obj.get("epk").and_then(Value::as_str).unwrap_or("");
    if !b64u_len(epk, 32) {
        return Err("bad envelope epk");
    }
    let kem = obj.get("kem").and_then(Value::as_str).unwrap_or("");
    if !b64u_len(kem, 1568) {
        return Err("bad envelope kem");
    }
    let nonce = obj.get("nonce").and_then(Value::as_str).unwrap_or("");
    if !b64u_len(nonce, 12) {
        return Err("bad envelope nonce");
    }
    let ct = obj.get("ct").and_then(Value::as_str).unwrap_or("");
    if !b64u_len(ct, 48) {
        return Err("bad envelope ciphertext");
    }
    let sig = obj.get("sig").and_then(Value::as_str).unwrap_or("");
    if !b64u_len(sig, 3373) {
        return Err("bad envelope signature");
    }
    Ok(json!({
        "v": 1,
        "alg": KEY_WRAP_ALG,
        "room": room_id,
        "epoch": epoch,
        "sender": sender,
        "account": account,
        "device": device,
        "signer": signer,
        "epk": epk,
        "kem": kem,
        "nonce": nonce,
        "ct": ct,
        "sig": sig,
    }))
}

fn normalize_envelopes(
    value: Option<&Value>,
    room_id: &str,
    epoch: u64,
    host_account: &str,
    expected_account: Option<&str>,
    max_total: usize,
) -> Result<Vec<(String, Value)>, &'static str> {
    let arr = value
        .and_then(Value::as_array)
        .ok_or("envelopes must be an array")?;
    if arr.is_empty() || arr.len() > max_total {
        return Err("invalid envelope count");
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut per_account: HashMap<String, usize> = HashMap::new();
    let mut seen_devices: HashMap<(String, String), ()> = HashMap::new();
    for v in arr {
        let normalized = normalize_envelope(v, room_id, epoch, host_account, expected_account)?;
        let account = normalized["account"].as_str().unwrap_or("").to_string();
        let device = normalized["device"].as_str().unwrap_or("").to_string();
        let n = per_account.entry(account.clone()).or_insert(0);
        *n += 1;
        if *n > MAX_ENVELOPES_PER_ACCOUNT {
            return Err("too many envelopes for one account");
        }
        if seen_devices.insert((account.clone(), device), ()).is_some() {
            return Err("duplicate device envelope");
        }
        out.push((account, normalized));
    }
    Ok(out)
}

/// HTTP ハンドラから返す JSON 応答。
pub struct SpaceReply {
    pub status: u16,
    pub reason: &'static str,
    pub body: Vec<u8>,
}

impl SpaceReply {
    fn json(status: u16, reason: &'static str, value: Value) -> Self {
        SpaceReply {
            status,
            reason,
            body: value.to_string().into_bytes(),
        }
    }
    fn error(status: u16, reason: &'static str, code: &str, message: &str) -> Self {
        Self::json(status, reason, json!({ "error": code, "message": message }))
    }
}

/// `SpaceService` を作る。設定の URL は `ws://` または `wss://` のみ受け付ける。
pub fn new_service(mut config: SpaceConfig) -> Result<SpaceService, String> {
    // 制御文字(改行など)は前後空白のトリムで消さず、設定ミスとして拒否する。
    if config.ws_url.chars().any(|c| c.is_control()) {
        return Err("space ws_url must not contain control characters".into());
    }
    let ws = config.ws_url.trim();
    let rest = ws
        .strip_prefix("wss://")
        .or_else(|| ws.strip_prefix("ws://"))
        .unwrap_or("");
    if rest.is_empty()
        || ws.len() > 300
        || ws.chars().any(|c| c.is_whitespace())
    {
        return Err("space ws_url must start with wss:// (or ws:// for local testing)".into());
    }
    config.ws_url = ws.to_string();
    if config.api_key.is_empty() || config.api_key.len() > 128 || config.api_secret.len() < 16 {
        return Err("space LiveKit API key/secret is missing or too short".into());
    }
    Ok(SpaceService {
        config,
        rooms: Mutex::new(HashMap::new()),
    })
}

fn base64url(data: &[u8]) -> String {
    kamelio_core::space::b64u_encode(data)
}

/// LiveKit の参加トークン(v2 JWT, HS256)を発行する。
fn issue_livekit_token(
    config: &SpaceConfig,
    room: &str,
    identity: &str,
    name: &str,
    role: &str,
    account: &str,
    now: u64,
) -> Result<String, String> {
    let exp = now.saturating_add(config.token_ttl_secs.max(60));
    let can_publish = role == "host" || role == "speaker";
    let metadata = serde_json::to_string(&json!({
        "role": role,
        "account": account,
    }))
    .map_err(|_| "metadata encode failed".to_string())?;
    let payload = json!({
        "iss": config.api_key,
        "sub": identity,
        "name": name,
        "nbf": now.saturating_sub(10),
        "exp": exp,
        "metadata": metadata,
        "video": {
            "room": room,
            "roomJoin": true,
            "roomAdmin": role == "host",
            "canPublish": can_publish,
            "canSubscribe": true,
            "canPublishData": can_publish,
            "canUpdateOwnMetadata": false,
            "hidden": false,
            "recorder": false,
        }
    });
    let header = base64url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let body = base64url(payload.to_string().as_bytes());
    let signing_input = format!("{header}.{body}");
    let sig = hmac_sha256(config.api_secret.as_bytes(), signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", base64url(&sig)))
}

fn cleanup(rooms: &mut HashMap<String, Room>, now: u64) {
    rooms.retain(|_, r| now < r.expires_at);
}

fn verify_host(room: &Room, host_key: &Value) -> Result<(), SpaceReply> {
    let key = host_key.as_str().unwrap_or("");
    let hash = hash_host_key(key).ok_or_else(|| {
        SpaceReply::error(
            403,
            "Forbidden",
            "host_key_invalid",
            "ホスト権限を確認できません",
        )
    })?;
    if !ct_eq(&hash, &room.host_key_hash) {
        return Err(SpaceReply::error(
            403,
            "Forbidden",
            "host_key_invalid",
            "ホスト権限を確認できません",
        ));
    }
    Ok(())
}

fn room_from_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/space/rooms/")?;
    let (id, action) = match rest.split_once('/') {
        Some((id, action)) => (id, Some(action)),
        None => (rest, None),
    };
    if !valid_room_id(id) {
        return None;
    }
    Some((id, action.unwrap_or("")))
}

fn parse_body(body: &[u8]) -> Result<Value, SpaceReply> {
    if body.len() > MAX_BODY_BYTES {
        return Err(SpaceReply::error(
            413,
            "Payload Too Large",
            "body_too_large",
            "リクエストが大きすぎます",
        ));
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| {
        SpaceReply::error(400, "Bad Request", "bad_json", "リクエストを解釈できません")
    })?;
    if !v.is_object() {
        return Err(SpaceReply::error(
            400,
            "Bad Request",
            "bad_json",
            "リクエストを解釈できません",
        ));
    }
    Ok(v)
}

/// `/space/*` のルーティング。`/space` 配下でなければ `None`。
/// スペースが無効(`service == None`)でも `/space/config` だけは
/// `{ "enabled": false }` を返す(クライアントが対応状況を判定できるように)。
pub fn handle(
    service: Option<&SpaceService>,
    method: &str,
    path: &str,
    body: &[u8],
) -> Option<SpaceReply> {
    if !path.starts_with("/space/") {
        return None;
    }
    // CORS プリフライトは http.rs の共通 OPTIONS 応答に任せる。
    if method == "OPTIONS" {
        return None;
    }
    if path == "/space/config" {
        if method != "GET" {
            return Some(SpaceReply::error(
                405,
                "Method Not Allowed",
                "method",
                "許可されていない操作です",
            ));
        }
        return Some(match service {
            Some(s) => SpaceReply::json(
                200,
                "OK",
                json!({
                    "enabled": true,
                    "wsUrl": s.config.ws_url,
                    "maxSpeakers": MAX_SPEAKERS,
                    "maxListeners": MAX_LISTENERS,
                    "keyWrapAlg": KEY_WRAP_ALG,
                }),
            ),
            None => SpaceReply::json(200, "OK", json!({ "enabled": false })),
        });
    }
    let Some(service) = service else {
        return Some(SpaceReply::error(
            404,
            "Not Found",
            "space_disabled",
            "このノードでは音声スペースが有効になっていません",
        ));
    };
    if method != "GET" && method != "POST" {
        return Some(SpaceReply::error(
            405,
            "Method Not Allowed",
            "method",
            "許可されていない操作です",
        ));
    }
    Some(dispatch(service, method, path, body))
}

fn dispatch(service: &SpaceService, method: &str, path: &str, body: &[u8]) -> SpaceReply {
    let now = now_secs();
    match (method, path) {
        ("POST", "/space/rooms") => create_room(service, body, now),
        ("GET", _) => {
            if let Some((id, "")) = room_from_path(path) {
                return get_room(service, id, now);
            }
            SpaceReply::error(404, "Not Found", "not_found", "見つかりません")
        }
        ("POST", _) => {
            let Some((id, action)) = room_from_path(path) else {
                return SpaceReply::error(404, "Not Found", "not_found", "見つかりません");
            };
            match action {
                "invites" => create_invite(service, id, body, now),
                "join" => join_with_invite(service, id, body, now),
                "join-host" => join_host(service, id, body, now),
                "state" => member_state(service, id, body, now),
                "roster" => host_roster(service, id, body, now),
                "rotate" => rotate_key(service, id, body, now),
                "end" => end_room(service, id, body, now),
                _ => SpaceReply::error(404, "Not Found", "not_found", "見つかりません"),
            }
        }
        _ => SpaceReply::error(
            405,
            "Method Not Allowed",
            "method",
            "許可されていない操作です",
        ),
    }
}

fn create_room(service: &SpaceService, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let title = clean_text(req.get("title").and_then(Value::as_str).unwrap_or(""), 80);
    if title.is_empty() {
        return SpaceReply::error(
            400,
            "Bad Request",
            "title_required",
            "スペースのタイトルを入力してください",
        );
    }
    let host_account = req
        .get("hostAccount")
        .and_then(Value::as_str)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !valid_account(&host_account) {
        return SpaceReply::error(
            400,
            "Bad Request",
            "bad_account",
            "アカウント ID が不正です",
        );
    }
    let host_name = clean_text(
        req.get("hostName").and_then(Value::as_str).unwrap_or(""),
        40,
    );
    if host_name.is_empty() {
        return SpaceReply::error(
            400,
            "Bad Request",
            "host_name_required",
            "ホスト名を入力してください",
        );
    }
    let host_key = random_hex::<32>();
    let Some(host_key_hash) = hash_host_key(&host_key) else {
        return SpaceReply::error(500, "Internal Server Error", "rng", "作成に失敗しました");
    };
    let id = random_hex::<12>();
    let room = Room {
        id: id.clone(),
        title,
        host_account,
        host_name,
        host_key_hash,
        created_at: now,
        expires_at: now.saturating_add(ROOM_TTL_SECS),
        active: true,
        epoch: 1,
        invites: HashMap::new(),
        members: HashMap::new(),
        host_member_id: None,
        key_envelopes: HashMap::new(),
    };
    let view = room.public_view();
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "作成に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    if rooms.len() >= MAX_ROOMS {
        return SpaceReply::error(
            503,
            "Service Unavailable",
            "room_capacity",
            "現在スペースを作成できません(ノードのルーム上限)",
        );
    }
    rooms.insert(id.clone(), room);
    SpaceReply::json(
        200,
        "OK",
        json!({
            "roomId": id,
            "hostKey": host_key,
            "epoch": 1,
            "room": view,
            "wsUrl": service.config.ws_url,
        }),
    )
}

fn get_room(service: &SpaceService, id: &str, now: u64) -> SpaceReply {
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "取得に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    match rooms.get(id) {
        Some(room) => SpaceReply::json(
            200,
            "OK",
            json!({
                "room": room.public_view(),
                "wsUrl": service.config.ws_url,
                "maxSpeakers": MAX_SPEAKERS,
                "maxListeners": MAX_LISTENERS,
            }),
        ),
        None => SpaceReply::error(
            404,
            "Not Found",
            "room_not_found",
            "スペースが見つかりません",
        ),
    }
}

fn create_invite(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "作成に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    let Some(room) = rooms.get_mut(id) else {
        return SpaceReply::error(
            404,
            "Not Found",
            "room_not_found",
            "スペースが見つかりません",
        );
    };
    if let Err(r) = verify_host(room, req.get("hostKey").unwrap_or(&Value::Null)) {
        return r;
    }
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let account = req
        .get("account")
        .and_then(Value::as_str)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !valid_account(&account) {
        return SpaceReply::error(
            400,
            "Bad Request",
            "bad_account",
            "招待する相手のアカウント ID が不正です",
        );
    }
    if account == room.host_account {
        return SpaceReply::error(
            400,
            "Bad Request",
            "invite_self",
            "自分自身は招待できません",
        );
    }
    let role = req.get("role").and_then(Value::as_str).unwrap_or("");
    if role != "speaker" && role != "listener" {
        return SpaceReply::error(400, "Bad Request", "bad_role", "役割が不正です");
    }
    let name = clean_text(req.get("name").and_then(Value::as_str).unwrap_or(""), 40);
    if name.is_empty() {
        return SpaceReply::error(
            400,
            "Bad Request",
            "name_required",
            "相手の表示名がありません",
        );
    }
    let envelopes = match normalize_envelopes(
        req.get("envelopes"),
        &room.id,
        room.epoch,
        &room.host_account,
        Some(&account),
        MAX_ENVELOPES_PER_ACCOUNT,
    ) {
        Ok(v) => v,
        Err(e) => return SpaceReply::error(400, "Bad Request", "bad_envelopes", e),
    };
    if envelopes.is_empty() {
        return SpaceReply::error(
            400,
            "Bad Request",
            "bad_envelopes",
            "端末向けの鍵ラップがありません",
        );
    }

    // 既存招待(同じアカウント)は席を二重に数えない。
    let existing = room.invites.get(&account).cloned();
    if let Some(inv) = &existing {
        if let Some(m) = room.member_by_invite(&inv.token) {
            if m.role != role {
                return SpaceReply::error(
                    409,
                    "Conflict",
                    "member_role_locked",
                    "参加済みのメンバーの役割は変更できません(退出させてから再招待してください)",
                );
            }
        }
    }
    let speaker_used = room.invite_count("speaker");
    let listener_used = room.invite_count("listener");
    let same_role = existing.as_ref().is_some_and(|i| i.role == role);
    if !same_role {
        if role == "speaker" && speaker_used + 1 >= MAX_SPEAKERS {
            // ホスト + 既存の話者招待で MAX_SPEAKERS を超える。
            return SpaceReply::error(
                409,
                "Conflict",
                "speaker_full",
                "話者の上限(5人)に達しています",
            );
        }
        if role == "listener" && listener_used >= MAX_LISTENERS {
            return SpaceReply::error(
                409,
                "Conflict",
                "listener_full",
                "リスナーの上限(30人)に達しています",
            );
        }
    }
    let token = existing
        .as_ref()
        .map(|i| i.token.clone())
        .unwrap_or_else(random_hex::<24>);
    let stored: Vec<Value> = envelopes.into_iter().map(|(_, v)| v).collect();
    // 現世代の配布用ラップとして保持する(参加時にここから返す)。
    room.key_envelopes.insert(account.clone(), stored);
    room.invites.insert(
        account.clone(),
        Invite {
            token: token.clone(),
            account: account.clone(),
            role: role.to_string(),
            name: name.clone(),
            created_at: now,
        },
    );
    SpaceReply::json(
        200,
        "OK",
        json!({
            "inviteToken": token,
            "account": account,
            "role": role,
            "name": name,
            "epoch": room.epoch,
            "expiresAt": room.expires_at,
        }),
    )
}

fn issue_member_token(
    service: &SpaceService,
    room: &Room,
    member: &Member,
    now: u64,
) -> Result<Value, String> {
    let jwt = issue_livekit_token(
        &service.config,
        &room.id,
        &member.identity,
        &member.name,
        &member.role,
        &member.account,
        now,
    )?;
    let envelopes = if member.role == "host" {
        Vec::new()
    } else {
        room.key_envelopes
            .get(&member.account)
            .cloned()
            .unwrap_or_default()
    };
    Ok(json!({
        "livekitToken": jwt,
        "wsUrl": service.config.ws_url,
        "room": room.public_view(),
        "hostAccount": room.host_account,
        "memberId": member.id,
        "identity": member.identity,
        "memberToken": member.token,
        "role": member.role,
        "name": member.name,
        "epoch": room.epoch,
        "envelopes": envelopes,
    }))
}

fn join_with_invite(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "参加に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    let Some(room) = rooms.get_mut(id) else {
        return SpaceReply::error(
            404,
            "Not Found",
            "room_not_found",
            "スペースが見つかりません",
        );
    };
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let invite_token = req.get("invite").and_then(Value::as_str).unwrap_or("");
    let account = req
        .get("account")
        .and_then(Value::as_str)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let Some(invite) = room.invite_by_token(invite_token).cloned() else {
        return SpaceReply::error(403, "Forbidden", "invite_invalid", "招待リンクが無効です");
    };
    if account != invite.account {
        return SpaceReply::error(
            403,
            "Forbidden",
            "invite_account_mismatch",
            "この招待は別のアカウント宛てです",
        );
    }
    if room
        .key_envelopes
        .get(&account)
        .map(|v| v.is_empty())
        .unwrap_or(true)
    {
        return SpaceReply::error(
            409,
            "Conflict",
            "key_unavailable",
            "この世代のルーム鍵がまだ配布されていません。ホストに再招待を依頼してください",
        );
    }
    let existing = room.member_by_invite(&invite.token).cloned();
    let member = if let Some(m) = existing {
        m
    } else {
        let member = Member {
            token: random_hex::<24>(),
            id: random_hex::<8>(),
            identity: format!("m_{}", random_hex::<8>()),
            account: invite.account.clone(),
            role: invite.role.clone(),
            name: invite.name.clone(),
            invite_token: Some(invite.token.clone()),
            joined_at: now,
        };
        room.members.insert(member.token.clone(), member.clone());
        member
    };
    match issue_member_token(service, room, &member, now) {
        Ok(v) => SpaceReply::json(200, "OK", v),
        Err(_) => SpaceReply::error(
            500,
            "Internal Server Error",
            "token",
            "参加トークンを発行できません",
        ),
    }
}

fn join_host(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "参加に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    let Some(room) = rooms.get_mut(id) else {
        return SpaceReply::error(
            404,
            "Not Found",
            "room_not_found",
            "スペースが見つかりません",
        );
    };
    if let Err(r) = verify_host(room, req.get("hostKey").unwrap_or(&Value::Null)) {
        return r;
    }
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let existing = room
        .host_member_id
        .as_deref()
        .and_then(|mid| room.member_by_id(mid))
        .cloned();
    let member = if let Some(m) = existing {
        m
    } else {
        let member = Member {
            token: random_hex::<24>(),
            id: random_hex::<8>(),
            identity: format!("h_{}", random_hex::<8>()),
            account: room.host_account.clone(),
            role: "host".to_string(),
            name: room.host_name.clone(),
            invite_token: None,
            joined_at: now,
        };
        room.host_member_id = Some(member.id.clone());
        room.members.insert(member.token.clone(), member.clone());
        member
    };
    match issue_member_token(service, room, &member, now) {
        Ok(v) => SpaceReply::json(200, "OK", v),
        Err(_) => SpaceReply::error(
            500,
            "Internal Server Error",
            "token",
            "参加トークンを発行できません",
        ),
    }
}

fn member_state(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "取得に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    let Some(room) = rooms.get(id) else {
        return SpaceReply::json(
            200,
            "OK",
            json!({ "active": false, "ended": true, "epoch": 0 }),
        );
    };
    let token = req.get("memberToken").and_then(Value::as_str).unwrap_or("");
    let Some(member) = room.members.get(token) else {
        return SpaceReply::error(
            403,
            "Forbidden",
            "member_invalid",
            "このスペースの参加権限がありません",
        );
    };
    // クライアントが既に同じ世代のラップ文を持っていれば再送しない
    // (常時ポーリングで数万バイトのラップ文を運び続けない)。
    let known_epoch = req.get("knownEpoch").and_then(Value::as_u64);
    let envelopes = if member.role == "host" || known_epoch == Some(room.epoch) {
        Vec::new()
    } else {
        room.key_envelopes
            .get(&member.account)
            .cloned()
            .unwrap_or_default()
    };
    SpaceReply::json(
        200,
        "OK",
        json!({
            "active": room.active,
            "ended": !room.active,
            "epoch": room.epoch,
            "role": member.role,
            "envelopes": envelopes,
            "room": room.public_view(),
        }),
    )
}

fn host_roster(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "取得に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    let Some(room) = rooms.get(id) else {
        return SpaceReply::error(
            404,
            "Not Found",
            "room_not_found",
            "スペースが見つかりません",
        );
    };
    if let Err(r) = verify_host(room, req.get("hostKey").unwrap_or(&Value::Null)) {
        return r;
    }
    let mut invites: Vec<Value> = room
        .invites
        .values()
        .map(|i| {
            let joined = room.member_by_invite(&i.token).is_some();
            let has_key = room
                .key_envelopes
                .get(&i.account)
                .is_some_and(|v| !v.is_empty());
            json!({
                "inviteToken": i.token,
                "account": i.account,
                "role": i.role,
                "name": i.name,
                "joined": joined,
                "hasKey": has_key,
                "createdAt": i.created_at,
            })
        })
        .collect();
    invites.sort_by(|a, b| a["createdAt"].as_u64().cmp(&b["createdAt"].as_u64()));
    let mut members: Vec<Value> = room
        .members
        .values()
        .map(|m| {
            json!({
                "memberId": m.id,
                "identity": m.identity,
                "account": m.account,
                "role": m.role,
                "name": m.name,
                "joinedAt": m.joined_at,
            })
        })
        .collect();
    members.sort_by(|a, b| a["joinedAt"].as_u64().cmp(&b["joinedAt"].as_u64()));
    SpaceReply::json(
        200,
        "OK",
        json!({
            "room": room.public_view(),
            "maxSpeakers": MAX_SPEAKERS,
            "maxListeners": MAX_LISTENERS,
            "speakerSeatsUsed": 1 + room.invite_count("speaker"),
            "listenerSeatsUsed": room.invite_count("listener"),
            "invites": invites,
            "members": members,
        }),
    )
}

fn rotate_key(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "更新に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    let Some(room) = rooms.get_mut(id) else {
        return SpaceReply::error(
            404,
            "Not Found",
            "room_not_found",
            "スペースが見つかりません",
        );
    };
    if let Err(r) = verify_host(room, req.get("hostKey").unwrap_or(&Value::Null)) {
        return r;
    }
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let Some(new_epoch) = room.epoch.checked_add(1) else {
        return SpaceReply::error(409, "Conflict", "epoch_overflow", "世代を進められません");
    };
    if req.get("epoch").and_then(Value::as_u64) != Some(new_epoch) {
        return SpaceReply::error(
            409,
            "Conflict",
            "epoch_mismatch",
            "ルームの世代が変わっています。読み直してください",
        );
    }

    // 先にキック対象(参加者 ID またはアカウント ID)を検証し、
    // ローテーションと 1 回で確定する。
    let kicked_account: Option<String> = if let Some(mid) = req
        .get("kickMemberId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        match room.member_by_id(mid) {
            Some(m) if m.role != "host" => Some(m.account.clone()),
            Some(_) => {
                return SpaceReply::error(
                    400,
                    "Bad Request",
                    "cannot_kick_host",
                    "ホストは退出させられません",
                )
            }
            None => {
                return SpaceReply::error(
                    404,
                    "Not Found",
                    "member_not_found",
                    "対象の参加者が見つかりません",
                )
            }
        }
    } else if let Some(acc) = req
        .get("kickAccount")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let acc = acc.to_ascii_lowercase();
        if acc == room.host_account {
            return SpaceReply::error(
                400,
                "Bad Request",
                "cannot_kick_host",
                "ホストは退出させられません",
            );
        }
        let has_invite = room.invites.contains_key(&acc);
        let has_member = room
            .members
            .values()
            .any(|m| m.account == acc && m.role != "host");
        if !has_invite && !has_member {
            return SpaceReply::error(
                404,
                "Not Found",
                "member_not_found",
                "対象の参加者が見つかりません",
            );
        }
        Some(acc)
    } else {
        None
    };

    // 新しい世代で鍵ラップが必要なアカウント(残る招待と参加者)。
    let mut required_accounts: Vec<String> = Vec::new();
    for i in room.invites.values() {
        if kicked_account.as_deref() == Some(i.account.as_str()) {
            continue;
        }
        if !required_accounts.contains(&i.account) {
            required_accounts.push(i.account.clone());
        }
    }
    for m in room.members.values() {
        if m.role == "host" || kicked_account.as_deref() == Some(m.account.as_str()) {
            continue;
        }
        if !required_accounts.contains(&m.account) {
            required_accounts.push(m.account.clone());
        }
    }
    // 残る参加者がホストだけなら空配列(または省略)を許す。
    let envelopes = if required_accounts.is_empty() {
        match req.get("envelopes") {
            None => Vec::new(),
            Some(Value::Array(a)) if a.is_empty() => Vec::new(),
            Some(_) => {
                return SpaceReply::error(
                    400,
                    "Bad Request",
                    "unexpected_envelope",
                    "残る参加者または招待に無いアカウント向けの鍵ラップが含まれています",
                )
            }
        }
    } else {
        match normalize_envelopes(
            req.get("envelopes"),
            &room.id,
            new_epoch,
            &room.host_account,
            None,
            MAX_ENVELOPES_PER_ROTATE,
        ) {
            Ok(v) => v,
            Err(e) => return SpaceReply::error(400, "Bad Request", "bad_envelopes", e),
        }
    };
    let mut by_account: HashMap<String, Vec<Value>> = HashMap::new();
    for (account, env) in envelopes {
        if !required_accounts.contains(&account) {
            return SpaceReply::error(
                400,
                "Bad Request",
                "unexpected_envelope",
                "残る参加者または招待に無いアカウント向けの鍵ラップが含まれています",
            );
        }
        by_account.entry(account).or_default().push(env);
    }
    if required_accounts
        .iter()
        .any(|a| !by_account.contains_key(a))
    {
        return SpaceReply::error(
            409,
            "Conflict",
            "envelopes_incomplete",
            "残る参加者全員ぶんの鍵ラップが揃っていません。端末リストを取得してからやり直してください",
        );
    }

    if let Some(account) = kicked_account {
        room.members.retain(|_, m| m.account != account);
        room.invites.remove(&account);
    }
    room.epoch = new_epoch;
    room.key_envelopes = by_account;
    SpaceReply::json(
        200,
        "OK",
        json!({
            "ok": true,
            "epoch": room.epoch,
            "room": room.public_view(),
            "keyAccounts": required_accounts.len(),
        }),
    )
}

fn end_room(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "終了に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    let Some(room) = rooms.get_mut(id) else {
        return SpaceReply::error(
            404,
            "Not Found",
            "room_not_found",
            "スペースが見つかりません",
        );
    };
    if let Err(r) = verify_host(room, req.get("hostKey").unwrap_or(&Value::Null)) {
        return r;
    }
    room.active = false;
    room.invites.clear();
    room.key_envelopes.clear();
    // 参加者の memberToken は state 問い合わせで ended を受け取れるよう残す
    // (ルームごと期限切れで消えるまでは最大 12 時間)。
    SpaceReply::json(200, "OK", json!({ "ok": true, "room": room.public_view() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> SpaceService {
        new_service(SpaceConfig {
            ws_url: "wss://space.example.test".into(),
            api_key: "devkey".into(),
            api_secret: "devsecret-0123456789".into(),
            token_ttl_secs: 3600,
        })
        .unwrap()
    }

    fn call(s: &SpaceService, method: &str, path: &str, body: Value) -> (u16, Value) {
        let bytes = serde_json::to_vec(&body).unwrap();
        let r = handle(Some(s), method, path, &bytes).unwrap();
        let v: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        (r.status, v)
    }

    fn fake_envelope(room: &str, epoch: u64, host: &str, account: &str, device_seed: u8) -> Value {
        let mut sig = [0u8; 3373];
        sig[0] = device_seed;
        json!({
            "v": 1,
            "alg": KEY_WRAP_ALG,
            "room": room,
            "epoch": epoch,
            "sender": host,
            "account": account,
            "device": hex_encode(&[device_seed; 16]),
            "signer": hex_encode(&[0x5a; 16]),
            "epk": kamelio_core::space::b64u_encode(&[1u8; 32]),
            "kem": kamelio_core::space::b64u_encode(&[2u8; 1568]),
            "nonce": kamelio_core::space::b64u_encode(&[3u8; 12]),
            "ct": kamelio_core::space::b64u_encode(&[4u8; 48]),
            "sig": kamelio_core::space::b64u_encode(&sig),
        })
    }

    fn create(s: &SpaceService, host: &str) -> (String, String) {
        let (st, v) = call(
            s,
            "POST",
            "/space/rooms",
            json!({ "title": "テスト", "hostAccount": host, "hostName": "ホスト" }),
        );
        assert_eq!(st, 200);
        (
            v["roomId"].as_str().unwrap().to_string(),
            v["hostKey"].as_str().unwrap().to_string(),
        )
    }

    #[test]
    fn config_reports_disabled_without_service() {
        let r = handle(None, "GET", "/space/config", &[]).unwrap();
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["enabled"], false);
        let r = handle(None, "POST", "/space/rooms", b"{}").unwrap();
        assert_eq!(r.status, 404);
        assert!(handle(None, "GET", "/other", &[]).is_none());
        // OPTIONS は http.rs の共通 CORS 応答に委ねる。
        let s = service();
        assert!(handle(Some(&s), "OPTIONS", "/space/rooms", &[]).is_none());
    }

    #[test]
    fn config_rejects_bad_ws_url_and_normalizes_outer_whitespace() {
        let base = |ws: &str| SpaceConfig {
            ws_url: ws.into(),
            api_key: "devkey".into(),
            api_secret: "devsecret-0123456789".into(),
            token_ttl_secs: 3600,
        };
        for bad in ["http://x", "wss://a b", "wss://x\n", "wss://", ""] {
            assert!(new_service(base(bad)).is_err(), "{bad:?}");
        }
        let s = new_service(base("  wss://space.example.test  ")).unwrap();
        assert_eq!(s.ws_url(), "wss://space.example.test");
        assert!(new_service(SpaceConfig {
            api_secret: "short".into(),
            ..base("wss://space.example.test")
        })
        .is_err());
    }

    #[test]
    fn jwt_is_hs256_and_grants_role_permissions() {
        let s = service();
        let token = issue_livekit_token(
            &s.config,
            "room1",
            "m_1",
            "太郎",
            "listener",
            "[1u8; 32]",
            1000,
        )
        .unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header = kamelio_core::space::b64u_decode(parts[0]).unwrap();
        assert_eq!(&header[..], br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = kamelio_core::space::b64u_decode(parts[1]).unwrap();
        let v: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(v["iss"], "devkey");
        assert_eq!(v["sub"], "m_1");
        assert_eq!(v["video"]["room"], "room1");
        assert_eq!(v["video"]["roomJoin"], true);
        assert_eq!(v["video"]["canPublish"], false);
        assert_eq!(v["video"]["canSubscribe"], true);
        assert_eq!(v["video"]["roomAdmin"], false);
        assert_eq!(v["exp"], 4600);
        let sig = hmac_sha256(
            b"devsecret-0123456789",
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
        );
        assert_eq!(kamelio_core::space::b64u_decode(parts[2]).unwrap(), sig);

        let host =
            issue_livekit_token(&s.config, "room1", "h_1", "H", "host", "[1u8; 32]", 1000).unwrap();
        let hp: Value = serde_json::from_slice(
            &kamelio_core::space::b64u_decode(host.split('.').nth(1).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(hp["video"]["canPublish"], true);
        assert_eq!(hp["video"]["roomAdmin"], true);
    }

    #[test]
    fn invite_join_limits_and_key_delivery() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);

        let (st, host_join) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-host"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200);
        assert_eq!(host_join["role"], "host");
        assert_eq!(host_join["epoch"], 1);
        let host_member = host_join["memberToken"].as_str().unwrap().to_string();

        let peer = "b".repeat(64);
        let env = fake_envelope(&id, 1, &host, &peer, 7);
        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": peer,
                "role": "speaker",
                "name": "花子",
                "envelopes": [env],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let invite = inv["inviteToken"].as_str().unwrap().to_string();

        // 別アカウントでの消し込みは拒否。
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": invite, "account": "c".repeat(64) }),
        );
        assert_eq!(st, 403);

        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": invite, "account": peer }),
        );
        assert_eq!(st, 200, "{joined}");
        assert_eq!(joined["role"], "speaker");
        assert_eq!(joined["envelopes"].as_array().unwrap().len(), 1);
        assert_eq!(joined["hostAccount"], host);
        let member_token = joined["memberToken"].as_str().unwrap().to_string();

        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 200);
        assert_eq!(state["active"], true);
        assert_eq!(state["epoch"], 1);
        assert_eq!(state["envelopes"].as_array().unwrap().len(), 1);

        // 同じ世代を持っているクライアントにはラップ文を再送しない。
        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token, "knownEpoch": 1 }),
        );
        assert_eq!(st, 200);
        assert_eq!(state["envelopes"].as_array().unwrap().len(), 0);
        // 古い世代しか無ければ現世代のラップ文を返す。
        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token, "knownEpoch": 0 }),
        );
        assert_eq!(st, 200);
        assert_eq!(state["envelopes"].as_array().unwrap().len(), 1);

        // 参加済みでも同じ招待の再加入は同じメンバーとして新しい JWT を出す。
        let (st, again) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": invite, "account": peer }),
        );
        assert_eq!(st, 200);
        assert_eq!(again["memberId"], joined["memberId"]);

        let (st, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200, "{roster}");
        assert_eq!(roster["speakerSeatsUsed"], 2);
        assert_eq!(roster["listenerSeatsUsed"], 0);
        let _ = host_member;
    }

    #[test]
    fn seat_limits_are_enforced() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        // 話者はホスト含め 5 人まで → 追加招待は 4 人。
        for i in 0..4u8 {
            let acc = hex_encode(&[0x10 + i; 32]);
            let env = fake_envelope(&id, 1, &host, &acc, i + 1);
            let (st, v) = call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/invites"),
                json!({ "hostKey": host_key, "account": acc, "role": "speaker", "name": "S", "envelopes": [env] }),
            );
            assert_eq!(st, 200, "{v}");
        }
        let acc = hex_encode(&[0x20; 32]);
        let env = fake_envelope(&id, 1, &host, &acc, 9);
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({ "hostKey": host_key, "account": acc, "role": "speaker", "name": "S", "envelopes": [env] }),
        );
        assert_eq!(st, 409);
        assert_eq!(v["error"], "speaker_full");

        for i in 0..30u8 {
            // アカウント重複を避けるため 2 バイト目も変える。
            let mut raw = [0u8; 32];
            raw[0] = 0x80;
            raw[1] = i;
            let acc = hex_encode(&raw);
            let env = fake_envelope(&id, 1, &host, &acc, i + 20);
            let (st, v) = call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/invites"),
                json!({ "hostKey": host_key, "account": acc, "role": "listener", "name": "L", "envelopes": [env] }),
            );
            assert_eq!(st, 200, "{v}");
        }
        let mut raw = [0u8; 32];
        raw[0] = 0xff;
        let acc = hex_encode(&raw);
        let env = fake_envelope(&id, 1, &host, &acc, 3);
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({ "hostKey": host_key, "account": acc, "role": "listener", "name": "L", "envelopes": [env] }),
        );
        assert_eq!(st, 409);
        assert_eq!(v["error"], "listener_full");
    }

    #[test]
    fn rotation_requires_complete_envelopes_and_revokes_kicked_member() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let peer_a = "b".repeat(64);
        let peer_b = "c".repeat(64);
        let mut tokens = Vec::new();
        for (acc, seed) in [(&peer_a, 1u8), (&peer_b, 2u8)] {
            let env = fake_envelope(&id, 1, &host, acc, seed);
            call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/invites"),
                json!({ "hostKey": host_key, "account": acc, "role": "listener", "name": "L", "envelopes": [env] }),
            );
            // 招待トークンを取り直す(roster はホスト専用)。
            let (_, roster) = call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/roster"),
                json!({ "hostKey": host_key }),
            );
            let inv = roster["invites"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["account"] == acc.as_str())
                .unwrap()["inviteToken"]
                .as_str()
                .unwrap()
                .to_string();
            let (st, joined) = call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/join"),
                json!({ "invite": inv, "account": acc }),
            );
            assert_eq!(st, 200, "{joined}");
            tokens.push((
                acc.clone(),
                inv,
                joined["memberToken"].as_str().unwrap().to_string(),
                joined["memberId"].as_str().unwrap().to_string(),
            ));
        }

        // 1 人足りないラップではローテーションを拒否。
        let env_a = fake_envelope(&id, 2, &host, &peer_a, 11);
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/rotate"),
            json!({ "hostKey": host_key, "epoch": 2, "envelopes": [env_a] }),
        );
        assert_eq!(st, 409);
        assert_eq!(v["error"], "envelopes_incomplete");

        // B を蹴って A だけに新世代の鍵を配る。
        let env_a = fake_envelope(&id, 2, &host, &peer_a, 11);
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/rotate"),
            json!({
                "hostKey": host_key,
                "epoch": 2,
                "kickMemberId": tokens[1].3,
                "envelopes": [env_a],
            }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["epoch"], 2);

        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": tokens[1].2 }),
        );
        assert_eq!(st, 403);
        let (st, state_a) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": tokens[0].2 }),
        );
        assert_eq!(st, 200);
        assert_eq!(state_a["epoch"], 2);
        assert_eq!(state_a["envelopes"].as_array().unwrap().len(), 1);

        // 旧世代の招待で再加入しても現世代のラップが無ければ拒否される
        // (蹴られた B の招待は消えている)。
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": tokens[1].1, "account": peer_b }),
        );
        assert_eq!(st, 403);
    }

    #[test]
    fn end_room_stops_state_and_join() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let peer = "b".repeat(64);
        let env = fake_envelope(&id, 1, &host, &peer, 1);
        let (_, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({ "hostKey": host_key, "account": peer, "role": "listener", "name": "L", "envelopes": [env] }),
        );
        let invite = inv["inviteToken"].as_str().unwrap().to_string();
        let (_, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": invite, "account": peer }),
        );
        let mt = joined["memberToken"].as_str().unwrap().to_string();
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/end"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200);
        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": mt }),
        );
        assert_eq!(st, 200);
        assert_eq!(state["ended"], true);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": invite, "account": peer }),
        );
        assert_eq!(st, 410);
    }

    #[test]
    fn kick_account_removes_invite_and_allows_empty_envelopes() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let peer = "b".repeat(64);
        let env = fake_envelope(&id, 1, &host, &peer, 1);
        let (_, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({ "hostKey": host_key, "account": peer, "role": "listener", "name": "L", "envelopes": [env] }),
        );
        let invite = inv["inviteToken"].as_str().unwrap().to_string();
        let (_, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": invite, "account": peer }),
        );
        let mt = joined["memberToken"].as_str().unwrap().to_string();
        // 最後の 1 人を蹴ると残る参加者はホストだけになり、ラップは空でよい。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/rotate"),
            json!({ "hostKey": host_key, "epoch": 2, "kickAccount": peer, "envelopes": [] }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["epoch"], 2);
        assert_eq!(v["keyAccounts"], 0);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": mt }),
        );
        assert_eq!(st, 403);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": invite, "account": peer }),
        );
        assert_eq!(st, 403);
        // ホスト自身は蹴れない。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/rotate"),
            json!({ "hostKey": host_key, "epoch": 3, "kickAccount": host, "envelopes": [] }),
        );
        assert_eq!(st, 400);
        assert_eq!(v["error"], "cannot_kick_host");
    }

    #[test]
    fn envelopes_are_bound_to_room_epoch_and_recipient() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let peer = "b".repeat(64);
        let other = "c".repeat(64);
        let wrong_epoch = fake_envelope(&id, 2, &host, &peer, 1);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({ "hostKey": host_key, "account": peer, "role": "listener", "name": "L", "envelopes": [wrong_epoch] }),
        );
        assert_eq!(st, 400);
        let wrong_account = fake_envelope(&id, 1, &host, &other, 1);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({ "hostKey": host_key, "account": peer, "role": "listener", "name": "L", "envelopes": [wrong_account] }),
        );
        assert_eq!(st, 400);
        let wrong_sender = fake_envelope(&id, 1, &other, &peer, 1);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({ "hostKey": host_key, "account": peer, "role": "listener", "name": "L", "envelopes": [wrong_sender] }),
        );
        assert_eq!(st, 400);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({ "hostKey": "0".repeat(64), "account": peer, "role": "listener", "name": "L", "envelopes": [fake_envelope(&id, 1, &host, &peer, 1)] }),
        );
        assert_eq!(st, 403);
    }
}
