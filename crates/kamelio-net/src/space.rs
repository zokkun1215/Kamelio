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
use std::collections::{HashMap, HashSet, VecDeque};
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
/// 1 アカウントが同時に作成できるルームの上限。
const MAX_ROOMS_PER_ACCOUNT: usize = 8;
/// ルーム作成のレート制限(期間と、その期間に作成できる数)。
const ROOM_CREATE_WINDOW_SECS: u64 = 600;
const ROOM_CREATE_MAX_PER_WINDOW: usize = 16;
/// 公開スペースへの参加リクエストの TTL と 1 ルームあたりの保留上限。
const JOIN_REQUEST_TTL_SECS: u64 = 300;
const MAX_JOIN_REQUESTS_PER_ROOM: usize = 32;
/// 参加リクエスト作成のノード全体のレート制限(期間と上限)。
const JOIN_REQUEST_WINDOW_SECS: u64 = 60;
const JOIN_REQUEST_MAX_PER_WINDOW: usize = 120;
/// 1 リクエストの JSON 本文の上限。
const MAX_BODY_BYTES: usize = 1_900_000;
/// 1 アカウントあたりのラップ文の上限(端末数ぶん)。
const MAX_ENVELOPES_PER_ACCOUNT: usize = 16;
/// 1 回のローテーションで預かるラップ文の上限。
const MAX_ENVELOPES_PER_ROTATE: usize = 256;
/// 1 室あたりに保管するラップ文の総数上限(招待・参加者全員ぶん)。
/// 端末 16 台 × 34 アカウント(話者 4 + リスナー 30)の 544 個より低く抑え、
/// 無認証の招待発行でノードのメモリを増やされ続けないようにする。
const MAX_ENVELOPES_PER_ROOM: usize = 256;
/// ノード全体で保管するラップ文の総数上限(全ルーム合計。1 個約 8 KiB)。
const MAX_TOTAL_ENVELOPES: usize = 2048;
/// 1 室あたりの退出済み(拒否)アカウント数の上限。
const MAX_BANNED_ACCOUNTS: usize = 256;
/// ラップ文のアルゴリズム識別子。
pub const KEY_WRAP_ALG: &str = "x25519-mlkem1024-camellia256gcm-v1";
/// 共有 URL 用ラップ文のアルゴリズム識別子(`kamelio_core::space` と共用。二重定義で
/// 食い違わないよう向こうを参照する)。
pub const LINK_WRAP_ALG: &str = kamelio_core::space::LINK_WRAP_ALG;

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
    /// 直近のルーム作成時刻(レート制限用)。無認証の作成 API で全体の
    /// ルーム枠を一瞬で埋められないようにする。
    room_creations: Mutex<VecDeque<u64>>,
    /// 直近の公開スペース参加リクエスト作成時刻(ノード全体のレート制限用)。
    join_request_times: Mutex<VecDeque<u64>>,
}

impl SpaceService {
    /// ブラウザへ案内する LiveKit の WebSocket URL。
    pub fn ws_url(&self) -> &str {
        &self.config.ws_url
    }

    fn allow_room_create(&self, now: u64) -> bool {
        let Ok(mut times) = self.room_creations.lock() else {
            return false;
        };
        while times
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= ROOM_CREATE_WINDOW_SECS)
        {
            times.pop_front();
        }
        if times.len() >= ROOM_CREATE_MAX_PER_WINDOW {
            return false;
        }
        times.push_back(now);
        true
    }

    fn allow_join_request(&self, now: u64) -> bool {
        let Ok(mut times) = self.join_request_times.lock() else {
            return false;
        };
        while times
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= JOIN_REQUEST_WINDOW_SECS)
        {
            times.pop_front();
        }
        if times.len() >= JOIN_REQUEST_MAX_PER_WINDOW {
            return false;
        }
        times.push_back(now);
        true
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
    /// 公開スペースの参加リクエスト承認で発行された招待。退出時に席と招待を解放する。
    via_public: bool,
}

#[derive(Clone)]
struct Member {
    token: String,
    id: String,
    identity: String,
    account: String,
    role: String,
    name: String,
    /// プロフィールのアバター参照(`km1|image/...`)。空なら未設定。
    avatar: String,
    invite_token: Option<String>,
    /// 共有 URL(リンク)から参加したメンバー。true なら鍵は link_envelope で配る。
    via_link: bool,
    /// ホストから共同ホスト権限を付与されたメンバー(話者管理などを行える)。
    cohost: bool,
    joined_at: u64,
}

#[derive(Clone)]
struct LinkJoin {
    token: String,
    envelope: Value,
    /// リンク秘密の SHA-256 コミットメント(クライアント申告)。ホスト端末が
    /// 複製タブ等で別のリンク秘密に食い違ったとき検出するための公開値。
    commitment: Option<String>,
    created_at: u64,
}

/// 公開スペース一覧から送られた参加リクエスト。ホストが承認して
/// 通常のリスナー招待を作るまで保留する。
#[derive(Clone)]
struct JoinRequest {
    id: String,
    /// リクエスト送信者だけが結果を確認するための秘密トークン。
    token: String,
    account: String,
    name: String,
    avatar: String,
    created_at: u64,
    /// このリクエストを保持する期限。承認・拒否で延長する。
    expires_at: u64,
    /// ホストが承認したときの招待トークン。
    invite_token: Option<String>,
    denied: bool,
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
    /// 共有 URL(リンク)で参加できるリスナー用のリンクと、リンク秘密で包んだルーム鍵。
    link: Option<LinkJoin>,
    /// 直近のローテーションを要求したクライアントのランダム ID。
    /// 同じ newEpoch を狙った別ローテーションの成功と取り違えないために返す。
    rotation_id: Option<String>,
    /// 退出させられたアカウント。共有 URL からの再参加も拒否する。
    banned_accounts: HashSet<String>,
    /// 挙手しているリスナーの参加者 ID。
    speak_requests: HashSet<String>,
    /// ホストが昇格を依頼し、リスナーの同意待ちになっている参加者 ID。
    promote_requests: HashSet<String>,
    /// 公開スペース一覧に載せるか(ホストが明示的に切り替える。既定は非公開)。
    public: bool,
    /// 公開スペース一覧から送られた参加リクエスト(リクエスト ID → 内容)。
    join_requests: HashMap<String, JoinRequest>,
}

impl Room {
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
    fn member_by_link_account<'a>(&'a self, account: &str) -> Option<&'a Member> {
        self.members
            .values()
            .find(|m| m.via_link && m.account == account)
    }
    fn member_by_token<'a>(&'a self, token: &str) -> Option<&'a Member> {
        self.members.get(token)
    }
    /// 話者席を使っているアカウント(ホスト + 話者招待 + 話者メンバー)。
    fn speaker_accounts(&self) -> HashSet<&str> {
        let mut set: HashSet<&str> = HashSet::new();
        set.insert(self.host_account.as_str());
        for i in self.invites.values() {
            if i.role == "speaker" {
                set.insert(i.account.as_str());
            }
        }
        for m in self.members.values() {
            if m.role == "speaker" {
                set.insert(m.account.as_str());
            }
        }
        set
    }
    /// リスナー席を使っているアカウント(リスナー招待 + リスナーメンバー)。
    fn listener_accounts(&self) -> HashSet<&str> {
        let mut set: HashSet<&str> = HashSet::new();
        for i in self.invites.values() {
            if i.role == "listener" {
                set.insert(i.account.as_str());
            }
        }
        for m in self.members.values() {
            if m.role == "listener" {
                set.insert(m.account.as_str());
            }
        }
        set
    }
    /// 実際に参加中の話者アカウント(ホストを含む)。公開スペース一覧の表示に使う。
    fn speaker_member_accounts(&self) -> HashSet<&str> {
        let mut set: HashSet<&str> = HashSet::new();
        for m in self.members.values() {
            if m.role == "host" || m.role == "speaker" {
                set.insert(m.account.as_str());
            }
        }
        set
    }
    /// 実際に参加中のリスナーアカウント。公開スペース一覧の表示に使う。
    fn listener_member_accounts(&self) -> HashSet<&str> {
        let mut set: HashSet<&str> = HashSet::new();
        for m in self.members.values() {
            if m.role == "listener" {
                set.insert(m.account.as_str());
            }
        }
        set
    }
    fn public_view(&self) -> Value {
        json!({
            "id": self.id,
            "title": self.title,
            "hostName": self.host_name,
            "active": self.active,
            "public": self.public,
            "epoch": self.epoch,
            "rotationId": self.rotation_id,
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
        })
    }
}

fn envelope_count(envelopes: &HashMap<String, Vec<Value>>) -> usize {
    envelopes.values().map(Vec::len).sum()
}

fn total_envelopes(rooms: &HashMap<String, Room>) -> usize {
    rooms.values().map(|r| envelope_count(&r.key_envelopes)).sum()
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
    // 長さを先に確かめ、巨大な文字列の小文字化コピーをロック下で作らない。
    if host_key.len() != 64 {
        return None;
    }
    let bytes = hex_decode(&host_key.to_ascii_lowercase(), 32)?;
    Some(kamelio_crypto::hash::sha256(&bytes))
}

/// アカウント ID フィールドを正規化する。長さが 64 でなければ空文字を返し、
/// 巨大な入力の小文字化コピーを認証ロック下で作らない。
fn norm_account_value(value: Option<&Value>) -> String {
    match value.and_then(Value::as_str) {
        Some(s) if s.len() == 64 => s.to_ascii_lowercase(),
        _ => String::new(),
    }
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

/// 共有 URL 用ラップ文の形状だけを検証し、既知の項目だけの正準 JSON に直す。
/// リンク秘密はノードに渡らないため、暗号文の中身は検証できない。
fn normalize_link_envelope(
    value: &Value,
    room_id: &str,
    epoch: u64,
    host_account: &str,
) -> Result<Value, &'static str> {
    let obj = value.as_object().ok_or("linkEnvelope must be an object")?;
    if obj.get("v").and_then(Value::as_u64) != Some(1) {
        return Err("unsupported link envelope version");
    }
    if obj.get("alg").and_then(Value::as_str) != Some(LINK_WRAP_ALG) {
        return Err("unsupported link envelope algorithm");
    }
    if obj.get("room").and_then(Value::as_str) != Some(room_id) {
        return Err("link envelope room mismatch");
    }
    if obj.get("epoch").and_then(Value::as_u64) != Some(epoch) {
        return Err("link envelope epoch mismatch");
    }
    let sender = obj
        .get("sender")
        .and_then(Value::as_str)
        .filter(|s| valid_account(s))
        .ok_or("bad link envelope sender")?;
    if sender != host_account {
        return Err("link envelope sender is not the room host");
    }
    let nonce = obj.get("nonce").and_then(Value::as_str).unwrap_or("");
    if !b64u_len(nonce, 12) {
        return Err("bad link envelope nonce");
    }
    let ct = obj.get("ct").and_then(Value::as_str).unwrap_or("");
    if !b64u_len(ct, 48) {
        return Err("bad link envelope ciphertext");
    }
    Ok(json!({
        "v": 1,
        "alg": LINK_WRAP_ALG,
        "room": room_id,
        "epoch": epoch,
        "sender": sender,
        "nonce": nonce,
        "ct": ct,
    }))
}

/// クライアントが申告する 64 桁 16 進のコミットメント(任意)。
/// プロフィールのアバター参照を検証する(画像の km1 参照だけを受け付ける)。
fn normalize_avatar(value: Option<&Value>) -> Result<Option<String>, &'static str> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(Some(String::new())),
        Some(Value::String(s)) if valid_avatar_ref(s) => Ok(Some(s.clone())),
        Some(_) => Err("bad avatar"),
    }
}

fn valid_avatar_ref(s: &str) -> bool {
    if s.len() > 400 {
        return false;
    }
    let mut it = s.split('|');
    if it.next() != Some("km1") {
        return false;
    }
    if !matches!(
        it.next(),
        Some("image/png" | "image/jpeg" | "image/gif" | "image/webp")
    ) {
        return false;
    }
    let Some(len) = it.next().and_then(|v| v.parse::<u64>().ok()) else {
        return false;
    };
    let Some(chunks) = it.next().and_then(|v| v.parse::<u32>().ok()) else {
        return false;
    };
    let chunk_size = kamelio_core::attachment::CHUNK_SIZE as u64;
    if len == 0
        || len > 64 * 1024 * 1024
        || chunks == 0
        || chunks as u64 != len.div_ceil(chunk_size)
    {
        return false;
    }
    let Some(index) = it.next() else {
        return false;
    };
    let Some(key) = it.next() else {
        return false;
    };
    let Some(hash) = it.next() else {
        return false;
    };
    if it.next().is_some() {
        return false;
    }
    [index, key, hash]
        .iter()
        .all(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn normalize_commitment(value: Option<&Value>) -> Result<Option<String>, &'static str> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s))
            if s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()) =>
        {
            Ok(Some(s.to_ascii_lowercase()))
        }
        Some(_) => Err("bad link commitment"),
    }
}

/// ローテーション要求のランダム ID(任意、16〜64 桁の 16 進)。
fn normalize_rotation_id(value: Option<&Value>) -> Result<Option<String>, &'static str> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s))
            if (16..=64).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_hexdigit()) =>
        {
            Ok(Some(s.to_ascii_lowercase()))
        }
        Some(_) => Err("bad rotation id"),
    }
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
        room_creations: Mutex::new(VecDeque::new()),
        join_request_times: Mutex::new(VecDeque::new()),
    })
}

fn base64url(data: &[u8]) -> String {
    kamelio_core::space::b64u_encode(data)
}

/// LiveKit の参加トークン(v2 JWT, HS256)を発行する。
#[allow(clippy::too_many_arguments)]
fn issue_livekit_token(
    config: &SpaceConfig,
    room: &str,
    identity: &str,
    name: &str,
    role: &str,
    account: &str,
    avatar: &str,
    cohost: bool,
    now: u64,
    room_expires_at: u64,
) -> Result<String, String> {
    // ルーム終了・期限切れ後まで有効なトークンを残さない(ルームの寿命で頭打ち)。
    let exp = now
        .saturating_add(config.token_ttl_secs.max(60))
        .min(room_expires_at);
    let can_publish = role == "host" || role == "speaker";
    // アバター参照は他の参加者がプロフィール取得を待たずに表示できるよう
    // LiveKit の participant metadata に載せる(公開プロフィールの参照)。
    // cohost はミュート指示など共同ホストの制御メッセージの送信者確認に使う。
    let metadata = serde_json::to_string(&json!({
        "role": role,
        "account": account,
        "avatar": avatar,
        "cohost": cohost,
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
            // リスナーもスペース内チャット・リアクションを E2EE データストリームで送れる。
            "canPublishData": true,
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
    for room in rooms.values_mut() {
        // 承認済み・拒否済みも含め、保持期限を過ぎたリクエストは失効させる。
        // 承認・拒否時に期限を延長するので、依頼者は結果を取得する時間がある。
        room.join_requests.retain(|_, q| now < q.expires_at);
    }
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

/// ホスト権限の確認。`hostKey` (64 桁 16 進)に加え、共同ホストに付与された
/// メンバーの `memberToken` (48 桁 16 進)を同じ `hostKey` フィールドで受け付ける。
/// 鍵ラップを伴う操作(招待・リンク発行・ローテーション・終了)は `verify_host` のまま。
fn verify_host_manager(room: &Room, credential: &Value) -> Result<(), SpaceReply> {
    if verify_host(room, credential).is_ok() {
        return Ok(());
    }
    let token = credential.as_str().unwrap_or("");
    if let Some(member) = room.member_by_token(token) {
        if member.cohost {
            return Ok(());
        }
    }
    verify_host(room, credential)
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
        ("GET", "/space/public") => list_public_rooms(service, now),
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
                "invite-cancel" => cancel_invite(service, id, body, now),
                "join" => join_with_invite(service, id, body, now),
                "join-host" => join_host(service, id, body, now),
                "join-request" => create_join_request(service, id, body, now),
                "join-request-status" => join_request_status(service, id, body, now),
                "join-requests" => list_join_requests(service, id, body, now),
                "join-request-resolve" => resolve_join_request(service, id, body, now),
                "public" => set_room_public(service, id, body, now),
                "join-link" => join_with_link(service, id, body, now),
                "share-link" => create_share_link(service, id, body, now),
                "state" => member_state(service, id, body, now),
                "token" => refresh_member_token(service, id, body, now),
                "speak-request" => set_speak_request(service, id, body, now),
                "decline-speak" => decline_speak_request(service, id, body, now),
                "role" => update_member_role(service, id, body, now),
                "cohost" => set_cohost(service, id, body, now),
                "promote-accept" => accept_promotion(service, id, body, now),
                "promote-decline" => decline_promotion(service, id, body, now),
                "step-down" => step_down_from_speaker(service, id, body, now),
                "leave" => leave_member(service, id, body, now),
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
    let host_account = norm_account_value(req.get("hostAccount"));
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
        host_account: host_account.clone(),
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
        link: None,
        rotation_id: None,
        banned_accounts: HashSet::new(),
        speak_requests: HashSet::new(),
        promote_requests: HashSet::new(),
        public: false,
        join_requests: HashMap::new(),
    };
    let view = room.public_view();
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "作成に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    if rooms
        .values()
        .filter(|r| r.active && r.host_account == host_account)
        .count()
        >= MAX_ROOMS_PER_ACCOUNT
    {
        return SpaceReply::error(
            429,
            "Too Many Requests",
            "room_account_limit",
            "このアカウントで同時に作成できるスペースの上限に達しています",
        );
    }
    if !service.allow_room_create(now) {
        return SpaceReply::error(
            429,
            "Too Many Requests",
            "room_rate_limited",
            "スペースの作成が集中しています。しばらくしてから再試行してください",
        );
    }
    if rooms.len() >= MAX_ROOMS {
        // 終了済みルームは状態確認のため残すが、満杯時は最も古い終了済みルームを
        // 空けて新しいルームを作れるようにする(終了済みルームで枠を塞がない)。
        let ended = rooms
            .iter()
            .filter(|(_, r)| !r.active)
            .min_by_key(|(_, r)| r.expires_at)
            .map(|(id, _)| id.clone());
        match ended {
            Some(id) => {
                rooms.remove(&id);
            }
            None => {
                return SpaceReply::error(
                    503,
                    "Service Unavailable",
                    "room_capacity",
                    "現在スペースを作成できません(ノードのルーム上限)",
                );
            }
        }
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

fn public_listing_view(room: &Room) -> Value {
    json!({
        "id": room.id,
        "title": room.title,
        "hostName": room.host_name,
        "hostAccount": room.host_account,
        "active": room.active,
        "public": room.public,
        "epoch": room.epoch,
        "createdAt": room.created_at,
        "expiresAt": room.expires_at,
        "speakerSeatsUsed": room.speaker_member_accounts().len(),
        "listenerSeatsUsed": room.listener_member_accounts().len(),
        "maxSpeakers": MAX_SPEAKERS,
        "maxListeners": MAX_LISTENERS,
    })
}

/// 公開スペース一覧。公開設定されたアクティブなルームだけを新しい順に返す。
fn list_public_rooms(service: &SpaceService, now: u64) -> SpaceReply {
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "取得に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    let mut out: Vec<Value> = rooms
        .values()
        .filter(|r| r.public && r.active)
        .map(public_listing_view)
        .collect();
    out.sort_by(|a, b| {
        b["createdAt"]
            .as_u64()
            .cmp(&a["createdAt"].as_u64())
            .then_with(|| a["id"].as_str().cmp(&b["id"].as_str()))
    });
    SpaceReply::json(200, "OK", json!({ "rooms": out }))
}

/// ホストがルームを公開スペース一覧に載せるか切り替える。
fn set_room_public(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let public = match req.get("public").and_then(Value::as_bool) {
        Some(v) => v,
        None => {
            return SpaceReply::error(400, "Bad Request", "bad_public", "公開設定が不正です")
        }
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
    room.public = public;
    if !public {
        // 非公開化で未処理のリクエストは破棄する。承認済みは依頼者が結果を
        // 取りに来られるよう、失効期限まで残す。
        room.join_requests.retain(|_, q| q.invite_token.is_some());
    }
    SpaceReply::json(
        200,
        "OK",
        json!({ "ok": true, "public": room.public, "room": room.public_view() }),
    )
}

/// 公開スペースへリスナー参加をリクエストする(ホストの承認待ち)。
fn create_join_request(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let avatar = match normalize_avatar(req.get("avatar")) {
        Ok(v) => v.unwrap_or_default(),
        Err(e) => return SpaceReply::error(400, "Bad Request", "bad_avatar", e),
    };
    let account = norm_account_value(req.get("account"));
    if !valid_account(&account) {
        return SpaceReply::error(
            400,
            "Bad Request",
            "bad_account",
            "アカウント ID が不正です",
        );
    }
    let name = clean_text(req.get("name").and_then(Value::as_str).unwrap_or(""), 40);
    if name.is_empty() {
        return SpaceReply::error(
            400,
            "Bad Request",
            "name_required",
            "表示名を入力してください",
        );
    }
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
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    if !room.public {
        return SpaceReply::error(
            403,
            "Forbidden",
            "not_public",
            "このスペースは公開されていません",
        );
    }
    if account == room.host_account {
        return SpaceReply::error(
            400,
            "Bad Request",
            "join_self",
            "ホストは参加リクエストできません",
        );
    }
    if room.banned_accounts.contains(&account) {
        return SpaceReply::error(
            403,
            "Forbidden",
            "join_banned",
            "このスペースには参加できません",
        );
    }
    if room.members.values().any(|m| m.account == account) {
        // 既存メンバーの再接続に公開参加リクエストを使わせない。リクエストには
        // アカウント所有証明が無く、第三者でも既存メンバーのアカウント ID を名乗れる。
        // 本人は元の招待リンク/共有 URL、またはホストの再招待で戻る。
        return SpaceReply::error(
            409,
            "Conflict",
            "already_member",
            "既存のメンバーです。元の招待リンクまたは共有URLから再接続するか、ホストに退出させてもらってから再参加してください",
        );
    }
    let listener_full = {
        let listeners = room.listener_accounts();
        !listeners.contains(account.as_str()) && listeners.len() >= MAX_LISTENERS
    };
    if listener_full {
        return SpaceReply::error(
            409,
            "Conflict",
            "listener_full",
            "リスナーの上限(30人)に達しています",
        );
    }
    // account は未認証の自己申告なので、同じ account の既存リクエストを消さない
    // (第三者が他人の account を名乗るだけで保留・承認済みを消せないようにする)。
    // 同一アカウントの再送は別の未処理リクエストとして上限内で保持される。
    let evict_id = if room.join_requests.len() >= MAX_JOIN_REQUESTS_PER_ROOM {
        // 追い出しは未処理を優先し、拒否済みを次に選ぶ。承認済みは依頼者が
        // 招待トークンを受け取るまで追い出さない。
        let oldest_pending = room
            .join_requests
            .values()
            .filter(|q| q.invite_token.is_none() && !q.denied)
            .min_by_key(|q| q.created_at)
            .map(|q| q.id.clone());
        let oldest_denied = room
            .join_requests
            .values()
            .filter(|q| q.denied)
            .min_by_key(|q| q.created_at)
            .map(|q| q.id.clone());
        match oldest_pending.or(oldest_denied) {
            Some(id) => Some(id),
            None => {
                return SpaceReply::error(
                    429,
                    "Too Many Requests",
                    "join_request_capacity",
                    "参加リクエストの受付枠が一杯です。しばらくしてから再試行してください",
                )
            }
        }
    } else {
        None
    };
    if !service.allow_join_request(now) {
        return SpaceReply::error(
            429,
            "Too Many Requests",
            "join_request_rate_limited",
            "参加リクエストが集中しています。しばらくしてから再試行してください",
        );
    }
    if let Some(id) = evict_id {
        room.join_requests.remove(&id);
    }
    let request_id = random_hex::<12>();
    let token = random_hex::<24>();
    let expires_at = now.saturating_add(JOIN_REQUEST_TTL_SECS);
    room.join_requests.insert(
        request_id.clone(),
        JoinRequest {
            id: request_id.clone(),
            token: token.clone(),
            account,
            name,
            avatar,
            created_at: now,
            expires_at,
            invite_token: None,
            denied: false,
        },
    );
    SpaceReply::json(
        200,
        "OK",
        json!({
            "requestId": request_id,
            "token": token,
            "status": "pending",
            "expiresAt": expires_at,
        }),
    )
}

fn join_request_status(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let request_id = req
        .get("requestId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let token = req.get("token").and_then(Value::as_str).unwrap_or("");
    if request_id.is_empty() || token.is_empty() {
        return SpaceReply::error(
            400,
            "Bad Request",
            "bad_request",
            "参加リクエストが不正です",
        );
    }
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(500, "Internal Server Error", "lock", "取得に失敗しました")
        }
    };
    cleanup(&mut rooms, now);
    let Some(room) = rooms.get(id) else {
        return SpaceReply::json(200, "OK", json!({ "status": "expired" }));
    };
    if !room.active {
        return SpaceReply::json(200, "OK", json!({ "status": "expired" }));
    }
    let Some(q) = room.join_requests.get(request_id) else {
        return SpaceReply::json(200, "OK", json!({ "status": "expired" }));
    };
    // 非公開化後は未処理リクエストを返さない。承認済みは依頼者が招待トークンを
    // 取得できるよう、失効するまで返す。
    if !room.public && q.invite_token.is_none() {
        return SpaceReply::json(200, "OK", json!({ "status": "expired" }));
    }
    if !ct_eq(q.token.as_bytes(), token.as_bytes()) {
        return SpaceReply::error(
            403,
            "Forbidden",
            "bad_request_token",
            "参加リクエストを確認できません",
        );
    }
    if q.denied {
        SpaceReply::json(200, "OK", json!({ "status": "denied" }))
    } else if let Some(inv) = q.invite_token.as_deref() {
        SpaceReply::json(
            200,
            "OK",
            json!({ "status": "approved", "inviteToken": inv }),
        )
    } else {
        SpaceReply::json(200, "OK", json!({ "status": "pending" }))
    }
}

fn list_join_requests(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    let mut requests: Vec<Value> = if room.active && room.public {
        room.join_requests
            .values()
            .filter(|q| q.invite_token.is_none() && !q.denied)
            .map(|q| {
                json!({
                    "requestId": q.id,
                    "account": q.account,
                    "name": q.name,
                    "avatar": q.avatar,
                    "createdAt": q.created_at,
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    requests.sort_by(|a, b| {
        a["createdAt"]
            .as_u64()
            .cmp(&b["createdAt"].as_u64())
            .then_with(|| a["requestId"].as_str().cmp(&b["requestId"].as_str()))
    });
    // 同じアカウントの再送で重複が残っても、ホスト一覧は最初の1件だけ表示する
    // (承認・拒否は同じアカウントの未処理全体へ適用される)。
    let mut seen_accounts: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(requests.len());
    requests.retain(|r| {
        let account = r["account"].as_str().unwrap_or("").to_string();
        seen_accounts.insert(account)
    });
    SpaceReply::json(200, "OK", json!({ "requests": requests }))
}

fn resolve_join_request(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    let request_id = req
        .get("requestId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let action = req.get("action").and_then(Value::as_str).unwrap_or("");
    let Some(pending) = room.join_requests.get(request_id).cloned() else {
        return SpaceReply::error(
            404,
            "Not Found",
            "request_not_found",
            "参加リクエストが見つかりません(期限切れの可能性があります)",
        );
    };
    if pending.invite_token.is_some() || pending.denied {
        return SpaceReply::error(
            409,
            "Conflict",
            "request_resolved",
            "この参加リクエストは処理済みです",
        );
    }
    let status = match action {
        "deny" => {
            let account = pending.account.clone();
            for q in room.join_requests.values_mut() {
                if q.account == account && q.invite_token.is_none() && !q.denied {
                    q.denied = true;
                    q.invite_token = None;
                    q.expires_at = now.saturating_add(JOIN_REQUEST_TTL_SECS);
                }
            }
            "denied"
        }
        "approve" => {
            // 既存メンバーの再接続を公開参加リクエスト経由で承認しない。リクエストに
            // 所有証明が無いため、承認すると既存メンバーの招待トークン・セッションが
            // 依頼者へ渡り、役割・席を乗っ取られる。本人は元の招待/共有 URL を使う。
            if room.members.values().any(|m| m.account == pending.account) {
                return SpaceReply::error(
                    409,
                    "Conflict",
                    "already_member",
                    "既存のメンバーです。元の招待リンクまたは共有URLから再接続するか、ホストに退出させてもらってから再参加してください",
                );
            }
            let invite_token = req
                .get("inviteToken")
                .and_then(Value::as_str)
                .unwrap_or("");
            let Some(invite) = room.invite_by_token(invite_token).cloned() else {
                return SpaceReply::error(
                    400,
                    "Bad Request",
                    "invite_invalid",
                    "招待リンクが無効です",
                );
            };
            if invite.account != pending.account {
                return SpaceReply::error(
                    400,
                    "Bad Request",
                    "invite_account_mismatch",
                    "この招待は参加リクエストのアカウント宛てではありません",
                );
            }
            // 公開スペースからの新規参加はリスナー招待のみ。既存メンバー(タブ終了などで
            // 登録が残った話者など)の再接続は、その役割の招待を再利用して役割を保つ。
            let role_matches_member = room
                .members
                .values()
                .any(|m| m.account == pending.account && m.role == invite.role);
            if invite.role != "listener" && !role_matches_member {
                return SpaceReply::error(
                    400,
                    "Bad Request",
                    "invite_role_invalid",
                    "公開スペースからの参加はリスナーとしてのみ承認できます",
                );
            }
            if let Some(inv) = room
                .invites
                .values_mut()
                .find(|i| i.token == invite.token)
            {
                inv.via_public = true;
            }
            let account = pending.account.clone();
            for q in room.join_requests.values_mut() {
                if q.account == account && q.invite_token.is_none() && !q.denied {
                    q.invite_token = Some(invite.token.clone());
                    q.expires_at = now.saturating_add(JOIN_REQUEST_TTL_SECS);
                }
            }
            "approved"
        }
        _ => {
            return SpaceReply::error(400, "Bad Request", "bad_action", "操作が不正です")
        }
    };
    SpaceReply::json(
        200,
        "OK",
        json!({ "ok": true, "requestId": request_id, "status": status }),
    )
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
    let total_before = total_envelopes(&rooms);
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
    let account = norm_account_value(req.get("account"));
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
    if room.member_by_link_account(&account).is_some() {
        return SpaceReply::error(
            409,
            "Conflict",
            "member_link_exists",
            "このアカウントは参加URLから参加済みです。ルーム画面の参加者一覧から役割を変更してください",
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
    // 公開スペースの参加承認で、タブ終了などにより登録が残った既存メンバーへ
    // 再招待するときは、現在の役割を維持したまま同じ招待を使い回す(既存メンバーの
    // 役割を招待発行で変えない。昇格は通常の同意フローを通す)。
    let keep_joined_role = req
        .get("keepJoinedRole")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut effective_role = role.to_string();
    if let Some(m) = existing
        .as_ref()
        .and_then(|inv| room.member_by_invite(&inv.token))
    {
        if m.role != role {
            if !keep_joined_role {
                return SpaceReply::error(
                    409,
                    "Conflict",
                    "member_role_locked",
                    "参加済みのメンバーの役割は変更できません(退出させてから再招待してください)",
                );
            }
            effective_role = m.role.clone();
        }
    }
    let same_role = existing
        .as_ref()
        .is_some_and(|i| i.role == effective_role);
    if !same_role {
        if effective_role == "speaker" {
            let speakers = room.speaker_accounts();
            if !speakers.contains(account.as_str()) && speakers.len() >= MAX_SPEAKERS {
                // ホスト + 既存の話者招待/メンバーで MAX_SPEAKERS を超える。
                return SpaceReply::error(
                    409,
                    "Conflict",
                    "speaker_full",
                    "話者の上限(5人)に達しています",
                );
            }
        }
        if effective_role == "listener" {
            let listeners = room.listener_accounts();
            if !listeners.contains(account.as_str()) && listeners.len() >= MAX_LISTENERS {
                return SpaceReply::error(
                    409,
                    "Conflict",
                    "listener_full",
                    "リスナーの上限(30人)に達しています",
                );
            }
        }
    }
    // 既存メンバーまたは承認済みの参加リクエストが参照している招待は、
    // 同じトークンを使い回す(差し替えると古いトークンで参加できなくなるため)。
    // それ以外の未参加アカウントの招待を差し替えるときはトークンを作り直し、
    // 古いトークンを持つ遅延キャンセル(cancel_invite)が更新後の招待を消せないようにする。
    let keep_token = existing.as_ref().is_some_and(|i| {
        room.member_by_invite(&i.token).is_some()
            || room
                .join_requests
                .values()
                .any(|q| q.invite_token.as_deref() == Some(i.token.as_str()))
    });
    // トークンを使い回すときは公開スペース承認由来の印(via_public)も引き継ぐ。
    // 失うと退出時に招待が解放されず(ゴースト招待)、再接続時の共同ホスト権限の
    // 非引き継ぎ(join_with_invite)も効かなくなる。
    let via_public = keep_token
        && existing.as_ref().is_some_and(|i| i.via_public);
    let token = if keep_token {
        existing
            .as_ref()
            .map(|i| i.token.clone())
            .unwrap_or_else(random_hex::<24>)
    } else {
        random_hex::<24>()
    };
    let stored: Vec<Value> = envelopes.into_iter().map(|(_, v)| v).collect();
    // ラップ文は 1 個あたり数 KiB あり、無認証の招待発行でノードのメモリを
    // 増やされ続けないよう、ルーム単位・ノード全体で保管数を有界化する。
    let room_before = envelope_count(&room.key_envelopes);
    let replacing = room.key_envelopes.get(&account).map(Vec::len).unwrap_or(0);
    let room_after = room_before.saturating_sub(replacing) + stored.len();
    if room_after > MAX_ENVELOPES_PER_ROOM {
        return SpaceReply::error(
            409,
            "Conflict",
            "envelope_capacity",
            "このルームの鍵配布データの保管上限に達しました。不要な招待を取り消してから再試行してください",
        );
    }
    if total_before.saturating_sub(room_before) + room_after > MAX_TOTAL_ENVELOPES {
        return SpaceReply::error(
            429,
            "Too Many Requests",
            "envelope_capacity",
            "ノード全体の鍵配布データの保管上限に達しました。しばらくしてから再試行してください",
        );
    }
    // 現世代の配布用ラップとして保持する(参加時にここから返す)。
    room.key_envelopes.insert(account.clone(), stored);
    room.invites.insert(
        account.clone(),
        Invite {
            token: token.clone(),
            account: account.clone(),
            role: effective_role.clone(),
            name: name.clone(),
            created_at: now,
            via_public,
        },
    );
    SpaceReply::json(
        200,
        "OK",
        json!({
            "inviteToken": token,
            "account": account,
            "role": effective_role,
            "name": name,
            "epoch": room.epoch,
            "expiresAt": room.expires_at,
        }),
    )
}

/// 未使用の招待と鍵封筒だけを取り消す(ローテーションやアカウントの拒否は伴わない)。
/// 参加リクエストの承認に失敗した自動承認の後片付けに使う。承認済みリクエストや
/// 参加済みメンバーが参照している招待は消さず `removed: false` を返す。
fn cancel_invite(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut rooms = match service.rooms.lock() {
        Ok(g) => g,
        Err(_) => {
            return SpaceReply::error(
                500,
                "Internal Server Error",
                "lock",
                "招待の取り消しに失敗しました",
            )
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
    let account = norm_account_value(req.get("account"));
    let invite_token = req
        .get("inviteToken")
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(invite) = room.invites.get(&account).cloned() else {
        return SpaceReply::json(200, "OK", json!({ "ok": true, "removed": false }));
    };
    if invite.token != invite_token {
        return SpaceReply::json(200, "OK", json!({ "ok": true, "removed": false }));
    }
    let referenced = room.member_by_invite(invite_token).is_some()
        || room
            .join_requests
            .values()
            .any(|q| q.invite_token.as_deref() == Some(invite_token));
    if referenced {
        return SpaceReply::json(200, "OK", json!({ "ok": true, "removed": false }));
    }
    room.invites.remove(&account);
    room.key_envelopes.remove(&account);
    SpaceReply::json(200, "OK", json!({ "ok": true, "removed": true }))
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
        &member.avatar,
        member.cohost,
        now,
        room.expires_at,
    )?;
    let envelopes = if member.role == "host" || member.via_link {
        Vec::new()
    } else {
        room.key_envelopes
            .get(&member.account)
            .cloned()
            .unwrap_or_default()
    };
    let link_envelope = if member.via_link {
        room.link.as_ref().map(|l| l.envelope.clone())
    } else {
        None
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
        "avatar": member.avatar,
        "viaLink": member.via_link,
        "cohost": member.cohost,
        "epoch": room.epoch,
        "envelopes": envelopes,
        "linkEnvelope": link_envelope,
        "speakRequested": room.speak_requests.contains(&member.id),
        "promoteRequested": member.role == "listener" && room.promote_requests.contains(&member.id),
    }))
}

fn join_with_invite(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let avatar = match normalize_avatar(req.get("avatar")) {
        Ok(v) => v,
        Err(e) => return SpaceReply::error(400, "Bad Request", "bad_avatar", e),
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
    let account = norm_account_value(req.get("account"));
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
    let member = if let Some(mut m) = existing {
        if invite.via_public {
            // 公開スペースの参加リクエスト経由の再利用はアカウントの所有証明が
            // ない(受容済みの既知の限界)。役割は資料の受容範囲どおり維持するが、
            // 管理 API を触れる共同ホスト権限は引き継がない。
            m.cohost = false;
        }
        if let Some(avatar) = avatar {
            m.avatar = avatar;
        }
        // 再発行された招待の表示名に合わせる。
        m.name = invite.name.clone();
        // 再接続は同じ memberId/identity のままメンバートークンだけローテーションする
        // (旧タブの後片付け `/leave` が新しい接続の席を消さないため)。
        room.members.remove(&m.token);
        m.token = random_hex::<24>();
        room.members.insert(m.token.clone(), m.clone());
        m
    } else {
        let member = Member {
            token: random_hex::<24>(),
            id: random_hex::<8>(),
            identity: format!("m_{}", random_hex::<8>()),
            account: invite.account.clone(),
            role: invite.role.clone(),
            name: invite.name.clone(),
            avatar: avatar.unwrap_or_default(),
            invite_token: Some(invite.token.clone()),
            via_link: false,
            cohost: false,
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
    let avatar = match normalize_avatar(req.get("avatar")) {
        Ok(v) => v,
        Err(e) => return SpaceReply::error(400, "Bad Request", "bad_avatar", e),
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
    let member = if let Some(mut m) = existing {
        if let Some(avatar) = avatar {
            m.avatar = avatar;
        }
        // 再接続は同じ memberId/identity のままメンバートークンだけローテーションする
        // (旧タブの後片付け `/leave` が新しい接続の席を消さないため)。
        room.members.remove(&m.token);
        m.token = random_hex::<24>();
        room.members.insert(m.token.clone(), m.clone());
        m
    } else {
        let member = Member {
            token: random_hex::<24>(),
            id: random_hex::<8>(),
            identity: format!("h_{}", random_hex::<8>()),
            account: room.host_account.clone(),
            role: "host".to_string(),
            name: room.host_name.clone(),
            avatar: avatar.unwrap_or_default(),
            invite_token: None,
            via_link: false,
            cohost: false,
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

fn create_share_link(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    if req.get("epoch").and_then(Value::as_u64) != Some(room.epoch) {
        return SpaceReply::error(
            409,
            "Conflict",
            "epoch_mismatch",
            "ルームの世代が変わっています。読み直してください",
        );
    }
    let envelope = match normalize_link_envelope(
        req.get("envelope").unwrap_or(&Value::Null),
        &room.id,
        room.epoch,
        &room.host_account,
    ) {
        Ok(v) => v,
        Err(e) => return SpaceReply::error(400, "Bad Request", "bad_link_envelope", e),
    };
    let commitment = match normalize_commitment(req.get("commitment")) {
        Ok(v) => v,
        Err(e) => return SpaceReply::error(400, "Bad Request", "bad_link_commitment", e),
    };
    let new_token = req.get("newToken").and_then(Value::as_bool).unwrap_or(false);
    let (token, created_at, regenerated) = match &room.link {
        Some(l) if !new_token => (l.token.clone(), l.created_at, false),
        _ => (random_hex::<24>(), now, true),
    };
    room.link = Some(LinkJoin {
        token: token.clone(),
        envelope,
        commitment: commitment.clone(),
        created_at,
    });
    SpaceReply::json(
        200,
        "OK",
        json!({
            "linkToken": token,
            "epoch": room.epoch,
            "commitment": commitment,
            "createdAt": created_at,
            "expiresAt": room.expires_at,
            "regenerated": regenerated,
        }),
    )
}

fn join_with_link(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
    let req = match parse_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let avatar = match normalize_avatar(req.get("avatar")) {
        Ok(v) => v,
        Err(e) => return SpaceReply::error(400, "Bad Request", "bad_avatar", e),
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
    let link_token = req.get("link").and_then(Value::as_str).unwrap_or("");
    let Some(link) = room.link.as_ref() else {
        return SpaceReply::error(
            403,
            "Forbidden",
            "link_invalid",
            "参加URLが無効です。ホストに新しいURLを確認してください",
        );
    };
    if link.token != link_token {
        return SpaceReply::error(
            403,
            "Forbidden",
            "link_invalid",
            "参加URLが無効です。ホストに新しいURLを確認してください",
        );
    }
    let account = norm_account_value(req.get("account"));
    if !valid_account(&account) {
        return SpaceReply::error(400, "Bad Request", "bad_account", "アカウント ID が不正です");
    }
    if account == room.host_account {
        return SpaceReply::error(
            400,
            "Bad Request",
            "host_via_link",
            "ホストは参加URLからは参加できません",
        );
    }
    if room.banned_accounts.contains(&account) {
        return SpaceReply::error(
            403,
            "Forbidden",
            "link_banned",
            "このスペースから退出させられているため参加できません",
        );
    }
    // アカウント招待と共有 URL の二重メンバー(同一アカウントの複数 identity・席の二重取り)を防ぐ。
    if room.member_by_link_account(&account).is_none()
        && (room.invites.contains_key(&account)
            || room
                .members
                .values()
                .any(|m| m.account == account && !m.via_link))
    {
        return SpaceReply::error(
            409,
            "Conflict",
            "invite_exists",
            "このアカウントは招待リンクで参加できます。ホストから届いた招待リンクを開いてください",
        );
    }
    let name = clean_text(req.get("name").and_then(Value::as_str).unwrap_or(""), 40);
    if name.is_empty() {
        return SpaceReply::error(400, "Bad Request", "name_required", "表示名がありません");
    }
    let member_token = req
        .get("memberToken")
        .and_then(Value::as_str)
        .unwrap_or("");
    let member = if let Some(mut existing) = room.member_by_link_account(&account).cloned() {
        // 既存の共有リンク参加者は、現在の memberToken を知っている場合だけ再接続と
        // して扱う。account は LiveKit メタデータ等で公開されているため、無認証で
        // 引き継ぐとスピーカー・共同ホスト権限や席を第三者が乗っ取れる。
        if member_token.is_empty() {
            return SpaceReply::error(
                409,
                "Conflict",
                "member_token_required",
                "このアカウントはすでに参加しています。先に参加していたタブから再接続してください",
            );
        }
        if member_token != existing.token {
            return SpaceReply::error(
                403,
                "Forbidden",
                "member_invalid",
                "このスペースの参加権限がありません",
            );
        }
        // 同じアカウントの再入室は同じ memberId/identity を引き継ぎつつメンバートークンを
        // ローテーションする。旧タブの後片付け `/leave` が新しい接続の席を消さないため。
        let new_token = random_hex::<24>();
        room.members.remove(&existing.token);
        existing.token = new_token.clone();
        existing.name = name;
        if let Some(avatar) = avatar {
            existing.avatar = avatar;
        }
        room.members.insert(new_token, existing.clone());
        existing
    } else {
        let listeners = room.listener_accounts();
        if !listeners.contains(account.as_str()) && listeners.len() >= MAX_LISTENERS {
            return SpaceReply::error(
                409,
                "Conflict",
                "listener_full",
                "リスナーの上限(30人)に達しています",
            );
        }
        let member = Member {
            token: random_hex::<24>(),
            id: random_hex::<8>(),
            identity: format!("m_{}", random_hex::<8>()),
            account: account.clone(),
            role: "listener".to_string(),
            name,
            avatar: avatar.unwrap_or_default(),
            invite_token: None,
            via_link: true,
            cohost: false,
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

fn refresh_member_token(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let token = req.get("memberToken").and_then(Value::as_str).unwrap_or("");
    let Some(member) = room.member_by_token(token).cloned() else {
        return SpaceReply::error(
            403,
            "Forbidden",
            "member_invalid",
            "このスペースの参加権限がありません",
        );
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

fn set_speak_request(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let token = req.get("memberToken").and_then(Value::as_str).unwrap_or("");
    let Some(member) = room.member_by_token(token).cloned() else {
        return SpaceReply::error(
            403,
            "Forbidden",
            "member_invalid",
            "このスペースの参加権限がありません",
        );
    };
    if member.role != "listener" {
        room.speak_requests.remove(&member.id);
        return SpaceReply::json(200, "OK", json!({ "ok": true, "requested": false }));
    }
    let requested = req.get("requested").and_then(Value::as_bool).unwrap_or(false);
    if requested {
        room.speak_requests.insert(member.id.clone());
    } else {
        room.speak_requests.remove(&member.id);
    }
    SpaceReply::json(200, "OK", json!({ "ok": true, "requested": requested }))
}

fn decline_speak_request(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    if let Err(r) = verify_host_manager(room, req.get("hostKey").unwrap_or(&Value::Null)) {
        return r;
    }
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let member_id = req.get("memberId").and_then(Value::as_str).unwrap_or("");
    room.speak_requests.remove(member_id);
    SpaceReply::json(200, "OK", json!({ "ok": true, "memberId": member_id }))
}

fn update_member_role(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    if let Err(r) = verify_host_manager(room, req.get("hostKey").unwrap_or(&Value::Null)) {
        return r;
    }
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let member_id = req.get("memberId").and_then(Value::as_str).unwrap_or("");
    let role = req.get("role").and_then(Value::as_str).unwrap_or("");
    if role != "speaker" && role != "listener" {
        return SpaceReply::error(400, "Bad Request", "bad_role", "役割が不正です");
    }
    let Some(target) = room.member_by_id(member_id).cloned() else {
        return SpaceReply::error(
            404,
            "Not Found",
            "member_not_found",
            "対象の参加者が見つかりません",
        );
    };
    if target.role == "host" {
        return SpaceReply::error(
            400,
            "Bad Request",
            "cannot_change_host",
            "ホストの役割は変更できません",
        );
    }
    if target.role == role {
        // 同じ役割への操作は、同意待ちの昇格依頼(リスナー)や挙手の取り消しとして扱う。
        room.promote_requests.remove(&target.id);
        if role == "listener" {
            room.speak_requests.remove(&target.id);
        }
        return SpaceReply::json(
            200,
            "OK",
            json!({
                "ok": true,
                "memberId": target.id,
                "role": role,
                "promotionRequested": false,
            }),
        );
    }
    if role == "speaker" {
        // リスナーが自分から挙手している場合は本人の意思が確認できているので、そのまま承認する。
        // 挙手していないリスナーへの一方的な昇格は同意待ちにし、本人の承認後にロールを変える。
        if !room.speak_requests.contains(&target.id) {
            let speakers = room.speaker_accounts();
            if !speakers.contains(target.account.as_str()) && speakers.len() >= MAX_SPEAKERS {
                return SpaceReply::error(
                    409,
                    "Conflict",
                    "speaker_full",
                    "話者の上限(5人)に達しています",
                );
            }
            room.promote_requests.insert(target.id.clone());
            return SpaceReply::json(
                200,
                "OK",
                json!({
                    "ok": true,
                    "memberId": target.id,
                    "role": "listener",
                    "promotionRequested": true,
                }),
            );
        }
        let speakers = room.speaker_accounts();
        if !speakers.contains(target.account.as_str()) && speakers.len() >= MAX_SPEAKERS {
            return SpaceReply::error(
                409,
                "Conflict",
                "speaker_full",
                "話者の上限(5人)に達しています",
            );
        }
    } else {
        let listeners = room.listener_accounts();
        if !listeners.contains(target.account.as_str()) && listeners.len() >= MAX_LISTENERS {
            return SpaceReply::error(
                409,
                "Conflict",
                "listener_full",
                "リスナーの上限(30人)に達しています",
            );
        }
    }
    if let Some(m) = room.members.get_mut(&target.token) {
        m.role = role.to_string();
    }
    if let Some(inv_token) = target.invite_token.as_deref() {
        if let Some(inv) = room
            .invites
            .values_mut()
            .find(|i| i.token == inv_token && i.account == target.account)
        {
            inv.role = role.to_string();
        }
    }
    room.speak_requests.remove(&target.id);
    room.promote_requests.remove(&target.id);
    SpaceReply::json(
        200,
        "OK",
        json!({
            "ok": true,
            "memberId": target.id,
            "role": role,
            "promotionRequested": false,
        }),
    )
}

/// ホストが参加者へ共同ホスト権限を付与・取り消しする(元のホストの hostKey のみ)。
fn set_cohost(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    let member_id = req.get("memberId").and_then(Value::as_str).unwrap_or("");
    let enabled = req.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    let Some(target) = room.member_by_id(member_id).cloned() else {
        return SpaceReply::error(
            404,
            "Not Found",
            "member_not_found",
            "対象の参加者が見つかりません",
        );
    };
    if target.role == "host" {
        return SpaceReply::error(
            400,
            "Bad Request",
            "cannot_change_host",
            "ホストの権限は変更できません",
        );
    }
    if let Some(m) = room.members.get_mut(&target.token) {
        m.cohost = enabled;
    }
    SpaceReply::json(
        200,
        "OK",
        json!({ "ok": true, "memberId": target.id, "cohost": enabled }),
    )
}

/// リスナーがホストからのスピーカー昇格依頼に同意し、実際にスピーカーへ切り替える。
fn accept_promotion(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let token = req.get("memberToken").and_then(Value::as_str).unwrap_or("");
    let Some(member) = room.member_by_token(token).cloned() else {
        return SpaceReply::error(
            403,
            "Forbidden",
            "member_invalid",
            "このスペースの参加権限がありません",
        );
    };
    if member.role == "host" {
        return SpaceReply::error(
            400,
            "Bad Request",
            "cannot_change_host",
            "ホストの役割は変更できません",
        );
    }
    if member.role == "speaker" {
        room.promote_requests.remove(&member.id);
        return SpaceReply::json(
            200,
            "OK",
            json!({
                "ok": true,
                "memberId": member.id,
                "role": "speaker",
                "promotionRequested": false,
            }),
        );
    }
    if !room.promote_requests.contains(&member.id) {
        return SpaceReply::error(
            409,
            "Conflict",
            "promotion_not_requested",
            "スピーカーへの昇格リクエストはありません",
        );
    }
    let speakers = room.speaker_accounts();
    if !speakers.contains(member.account.as_str()) && speakers.len() >= MAX_SPEAKERS {
        room.promote_requests.remove(&member.id);
        return SpaceReply::error(
            409,
            "Conflict",
            "speaker_full",
            "話者の上限(5人)に達しています",
        );
    }
    if let Some(m) = room.members.get_mut(&member.token) {
        m.role = "speaker".to_string();
    }
    if let Some(inv_token) = member.invite_token.as_deref() {
        if let Some(inv) = room
            .invites
            .values_mut()
            .find(|i| i.token == inv_token && i.account == member.account)
        {
            inv.role = "speaker".to_string();
        }
    }
    room.speak_requests.remove(&member.id);
    room.promote_requests.remove(&member.id);
    SpaceReply::json(
        200,
        "OK",
        json!({
            "ok": true,
            "memberId": member.id,
            "role": "speaker",
            "promotionRequested": false,
        }),
    )
}

/// リスナーがホストからのスピーカー昇格依頼を断る(リスナーのまま)。
fn decline_promotion(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let token = req.get("memberToken").and_then(Value::as_str).unwrap_or("");
    let Some(member) = room.member_by_token(token).cloned() else {
        return SpaceReply::error(
            403,
            "Forbidden",
            "member_invalid",
            "このスペースの参加権限がありません",
        );
    };
    if member.role == "host" {
        return SpaceReply::error(
            400,
            "Bad Request",
            "cannot_change_host",
            "ホストの役割は変更できません",
        );
    }
    room.promote_requests.remove(&member.id);
    let role = member.role.clone();
    SpaceReply::json(
        200,
        "OK",
        json!({
            "ok": true,
            "memberId": member.id,
            "role": role,
            "promotionRequested": false,
        }),
    )
}

fn step_down_from_speaker(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
    if !room.active {
        return SpaceReply::error(410, "Gone", "room_ended", "このスペースは終了しています");
    }
    let token = req.get("memberToken").and_then(Value::as_str).unwrap_or("");
    let Some(member) = room.member_by_token(token).cloned() else {
        return SpaceReply::error(
            403,
            "Forbidden",
            "member_invalid",
            "このスペースの参加権限がありません",
        );
    };
    if member.role == "host" {
        return SpaceReply::error(
            400,
            "Bad Request",
            "cannot_change_host",
            "ホストはリスナーに変更できません",
        );
    }
    if member.role != "speaker" {
        return SpaceReply::json(
            200,
            "OK",
            json!({ "ok": true, "role": member.role }),
        );
    }
    let listeners = room.listener_accounts();
    if !listeners.contains(member.account.as_str()) && listeners.len() >= MAX_LISTENERS {
        return SpaceReply::error(
            409,
            "Conflict",
            "listener_full",
            "リスナーの上限(30人)に達しているためリスナーに戻れません",
        );
    }
    if let Some(m) = room.members.get_mut(&member.token) {
        m.role = "listener".to_string();
    }
    if let Some(inv_token) = member.invite_token.as_deref() {
        if let Some(inv) = room
            .invites
            .values_mut()
            .find(|i| i.token == inv_token && i.account == member.account)
        {
            inv.role = "listener".to_string();
        }
    }
    room.speak_requests.remove(&member.id);
    room.promote_requests.remove(&member.id);
    SpaceReply::json(200, "OK", json!({ "ok": true, "role": "listener" }))
}

fn leave_member(service: &SpaceService, id: &str, body: &[u8], now: u64) -> SpaceReply {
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
        // 退出済み・期限切れの後片付けでも冪等に成功を返す。
        return SpaceReply::json(200, "OK", json!({ "ok": true }));
    };
    if !room.active {
        return SpaceReply::json(200, "OK", json!({ "ok": true }));
    }
    let token = req.get("memberToken").and_then(Value::as_str).unwrap_or("");
    let Some(member) = room.member_by_token(token).cloned() else {
        return SpaceReply::json(200, "OK", json!({ "ok": true }));
    };
    // 退出・画面離脱したメンバーは招待方式にかかわらずメンバー登録を外し、
    // 外から見える参加人数と席を実態に合わせる(同じ招待リンクからの再入室は可能)。
    room.members.remove(token);
    room.speak_requests.remove(&member.id);
    room.promote_requests.remove(&member.id);
    if room.host_member_id.as_deref() == Some(member.id.as_str()) {
        room.host_member_id = None;
    }
    // 公開スペースの参加リクエスト承認で作られた招待は、退出したら招待ごと
    // 解放する(ゴースト招待で席が埋まらず、再参加は再リクエスト)。
    if !member.via_link {
        if let Some(inv_token) = member.invite_token.as_deref() {
            let public_account = room
                .invites
                .values()
                .find(|inv| {
                    inv.token == inv_token
                        && inv.account == member.account
                        && inv.via_public
                })
                .map(|inv| inv.account.clone());
            if let Some(account) = public_account {
                room.invites.remove(&account);
                room.key_envelopes.remove(&account);
                room.join_requests
                    .retain(|_, q| q.invite_token.as_deref() != Some(inv_token));
            }
        }
    }
    SpaceReply::json(200, "OK", json!({ "ok": true }))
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
    let same_epoch = known_epoch == Some(room.epoch);
    let envelopes = if member.role == "host" || member.via_link || same_epoch {
        Vec::new()
    } else {
        room.key_envelopes
            .get(&member.account)
            .cloned()
            .unwrap_or_default()
    };
    let link_envelope = if member.via_link && !same_epoch {
        room.link.as_ref().map(|l| l.envelope.clone())
    } else {
        None
    };
    let link_token = if member.via_link {
        room.link.as_ref().map(|l| l.token.clone())
    } else {
        None
    };
    SpaceReply::json(
        200,
        "OK",
        json!({
            "active": room.active,
            "ended": !room.active,
            "epoch": room.epoch,
            "role": member.role,
            "name": member.name,
            "avatar": member.avatar,
            "speakRequested": room.speak_requests.contains(&member.id),
            "promoteRequested": member.role == "listener" && room.promote_requests.contains(&member.id),
            "cohost": member.cohost,
            "envelopes": envelopes,
            "linkEnvelope": link_envelope,
            "linkToken": link_token,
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
    let credential = req.get("hostKey").unwrap_or(&Value::Null);
    if let Err(r) = verify_host_manager(room, credential) {
        return r;
    }
    // 招待トークン・共有 URL のトークンはホストにだけ返す(共同ホストは話者管理のみ)。
    let is_host = verify_host(room, credential).is_ok();
    let mut invites: Vec<Value> = if is_host {
        room.invites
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
            .collect()
    } else {
        Vec::new()
    };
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
                "avatar": m.avatar,
                "viaLink": m.via_link,
                "cohost": m.cohost,
                "promoteRequested": m.role == "listener" && room.promote_requests.contains(&m.id),
                "joinedAt": m.joined_at,
            })
        })
        .collect();
    members.sort_by(|a, b| a["joinedAt"].as_u64().cmp(&b["joinedAt"].as_u64()));
    let mut speak_requests: Vec<Value> = room
        .speak_requests
        .iter()
        .filter_map(|mid| room.member_by_id(mid))
        .filter(|m| m.role == "listener")
        .map(|m| {
            json!({
                "memberId": m.id,
                "identity": m.identity,
                "account": m.account,
                "name": m.name,
                "avatar": m.avatar,
                "viaLink": m.via_link,
                "joinedAt": m.joined_at,
            })
        })
        .collect();
    speak_requests.sort_by(|a, b| a["joinedAt"].as_u64().cmp(&b["joinedAt"].as_u64()));
    let link_view = if is_host {
        room.link.as_ref().map(|l| {
            json!({
                "linkToken": l.token,
                "epoch": l.envelope["epoch"],
                "commitment": l.commitment,
                "createdAt": l.created_at,
            })
        })
    } else {
        None
    };
    SpaceReply::json(
        200,
        "OK",
        json!({
            "room": room.public_view(),
            "maxSpeakers": MAX_SPEAKERS,
            "maxListeners": MAX_LISTENERS,
            "speakerSeatsUsed": room.speaker_accounts().len(),
            "listenerSeatsUsed": room.listener_accounts().len(),
            "invites": invites,
            "members": members,
            "speakRequests": speak_requests,
            "link": link_view,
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
    let total_before = total_envelopes(&rooms);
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
    let rotation_id = match normalize_rotation_id(req.get("rotationId")) {
        Ok(v) => v,
        Err(e) => return SpaceReply::error(400, "Bad Request", "bad_rotation_id", e),
    };
    let link_commitment = match normalize_commitment(req.get("linkCommitment")) {
        Ok(v) => v,
        Err(e) => return SpaceReply::error(400, "Bad Request", "bad_link_commitment", e),
    };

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
        let acc = if acc.len() == 64 {
            acc.to_ascii_lowercase()
        } else {
            String::new()
        };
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
    if let Some(acc) = kicked_account.as_deref() {
        if !room.banned_accounts.contains(acc) && room.banned_accounts.len() >= MAX_BANNED_ACCOUNTS {
            return SpaceReply::error(
                409,
                "Conflict",
                "ban_capacity",
                "退出させられるアカウント数の上限に達しました。スペースを終了して作り直してください",
            );
        }
    }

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
        if m.role == "host"
            || m.via_link
            || kicked_account.as_deref() == Some(m.account.as_str())
        {
            continue;
        }
        if !required_accounts.contains(&m.account) {
            required_accounts.push(m.account.clone());
        }
    }
    // 共有 URL が発行済みなら、新しい世代のリンク用ラップも必須。
    let next_link_envelope = if room.link.is_some() {
        match normalize_link_envelope(
            req.get("linkEnvelope").unwrap_or(&Value::Null),
            &room.id,
            new_epoch,
            &room.host_account,
        ) {
            Ok(v) => Some(v),
            Err(e) => return SpaceReply::error(400, "Bad Request", "bad_link_envelope", e),
        }
    } else {
        if req
            .get("linkEnvelope")
            .is_some_and(|v| !v.is_null())
        {
            return SpaceReply::error(
                400,
                "Bad Request",
                "unexpected_link_envelope",
                "共有URLが無いルームにリンク用の鍵ラップは指定できません",
            );
        }
        if req
            .get("linkCommitment")
            .is_some_and(|v| !v.is_null())
        {
            return SpaceReply::error(
                400,
                "Bad Request",
                "unexpected_link_commitment",
                "共有URLが無いルームにリンク秘密のコミットメントは指定できません",
            );
        }
        None
    };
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
    // 差し替え後の保管数が上限を超えないことを、状態を変更する前に確かめる。
    let room_before = envelope_count(&room.key_envelopes);
    let new_count: usize = by_account.values().map(Vec::len).sum();
    if new_count > MAX_ENVELOPES_PER_ROOM
        || total_before.saturating_sub(room_before) + new_count > MAX_TOTAL_ENVELOPES
    {
        return SpaceReply::error(
            429,
            "Too Many Requests",
            "envelope_capacity",
            "ノードの鍵配布データの保管上限に達しました。しばらくしてから再試行してください",
        );
    }

    if let Some(account) = kicked_account {
        room.members.retain(|_, m| m.account != account);
        room.invites.remove(&account);
        room.join_requests.retain(|_, q| q.account != account);
        let live_ids: HashSet<String> = room.members.values().map(|m| m.id.clone()).collect();
        room.speak_requests.retain(|mid| live_ids.contains(mid));
        room.promote_requests.retain(|mid| live_ids.contains(mid));
        // 退出させられたアカウントは共有 URL からも再参加できない。
        room.banned_accounts.insert(account);
    }
    room.epoch = new_epoch;
    room.rotation_id = rotation_id.clone();
    room.key_envelopes = by_account;
    if let (Some(link), Some(env)) = (room.link.as_mut(), next_link_envelope) {
        link.envelope = env;
        link.commitment = link_commitment;
    }
    SpaceReply::json(
        200,
        "OK",
        json!({
            "ok": true,
            "epoch": room.epoch,
            "rotationId": room.rotation_id,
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
    room.public = false;
    room.join_requests.clear();
    room.invites.clear();
    room.key_envelopes.clear();
    room.link = None;
    room.speak_requests.clear();
    room.promote_requests.clear();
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
            "",
            false,
            1000,
            4600,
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
        assert_eq!(v["video"]["canPublishData"], true);
        assert_eq!(v["video"]["roomAdmin"], false);
        assert_eq!(v["exp"], 4600);
        let sig = hmac_sha256(
            b"devsecret-0123456789",
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
        );
        assert_eq!(kamelio_core::space::b64u_decode(parts[2]).unwrap(), sig);

        let host =
            issue_livekit_token(&s.config, "room1", "h_1", "H", "host", "[1u8; 32]", "", false, 1000, 4600)
                .unwrap();
        let hp: Value = serde_json::from_slice(
            &kamelio_core::space::b64u_decode(host.split('.').nth(1).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(hp["video"]["canPublish"], true);
        assert_eq!(hp["video"]["canPublishData"], true);
        assert_eq!(hp["video"]["roomAdmin"], true);
    }

    #[test]
    fn avatar_refs_are_validated_and_carried_in_join_roster_and_token() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let avatar = format!(
            "km1|image/png|308|1|{}|{}|{}",
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64)
        );
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-host"),
            json!({ "hostKey": &host_key, "avatar": &avatar }),
        );
        assert_eq!(st, 200, "{joined}");
        assert_eq!(joined["avatar"], avatar);
        let token = joined["livekitToken"].as_str().unwrap();
        let token_payload: Value = serde_json::from_slice(
            &kamelio_core::space::b64u_decode(token.split('.').nth(1).unwrap()).unwrap(),
        )
        .unwrap();
        let meta: Value = serde_json::from_str(token_payload["metadata"].as_str().unwrap()).unwrap();
        assert_eq!(meta["avatar"], avatar);
        let (st, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": &host_key }),
        );
        assert_eq!(st, 200, "{roster}");
        assert_eq!(roster["members"][0]["avatar"], avatar);

        // 再入室でアバターを削除でき、不正な参照は拒否する。
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-host"),
            json!({ "hostKey": &host_key, "avatar": "" }),
        );
        assert_eq!(st, 200, "{joined}");
        assert_eq!(joined["avatar"], "");
        let (st, body) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-host"),
            json!({ "hostKey": &host_key, "avatar": "https://evil.example/a.png" }),
        );
        assert_eq!(st, 400, "{body}");
        assert_eq!(body["error"], "bad_avatar");
        let (st, body) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-host"),
            json!({ "hostKey": &host_key, "avatar": "km1|image/svg+xml|1|1|aa|bb|cc" }),
        );
        assert_eq!(st, 400, "{body}");
        assert_eq!(body["error"], "bad_avatar");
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

    fn fake_link_envelope(room: &str, epoch: u64, host: &str, seed: u8) -> Value {
        json!({
            "v": 1,
            "alg": LINK_WRAP_ALG,
            "room": room,
            "epoch": epoch,
            "sender": host,
            "nonce": kamelio_core::space::b64u_encode(&[seed; 12]),
            "ct": kamelio_core::space::b64u_encode(&[seed.wrapping_mul(3); 48]),
        })
    }

    fn decode_jwt_payload(token: &str) -> Value {
        let payload = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&kamelio_core::space::b64u_decode(payload).unwrap()).unwrap()
    }

    #[test]
    fn share_link_join_rotation_and_ban() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, link) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/share-link"),
            json!({
                "hostKey": host_key,
                "epoch": 1,
                "envelope": fake_link_envelope(&id, 1, &host, 1),
            }),
        );
        assert_eq!(st, 200, "{link}");
        let link_token = link["linkToken"].as_str().unwrap().to_string();
        assert_eq!(link_token.len(), 48);

        // 共有 URL から誰でも(アカウント単位で)リスナー参加できる。
        let peer = "b".repeat(64);
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": link_token, "account": peer, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{joined}");
        assert_eq!(joined["role"], "listener");
        assert_eq!(joined["viaLink"], true);
        assert_eq!(joined["envelopes"].as_array().unwrap().len(), 0);
        assert_eq!(joined["linkEnvelope"]["epoch"], 1);
        let jwt = decode_jwt_payload(joined["livekitToken"].as_str().unwrap());
        assert_eq!(jwt["video"]["canPublish"], false);
        assert_eq!(jwt["video"]["canPublishData"], true);
        let member_token = joined["memberToken"].as_str().unwrap().to_string();
        let member_id = joined["memberId"].as_str().unwrap().to_string();

        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token, "knownEpoch": 1 }),
        );
        assert_eq!(st, 200);
        assert_eq!(state["linkEnvelope"], Value::Null);
        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 200);
        assert_eq!(state["linkEnvelope"]["epoch"], 1);

        let (st, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200, "{roster}");
        assert_eq!(roster["listenerSeatsUsed"], 1);
        assert_eq!(roster["speakerSeatsUsed"], 1);
        assert_eq!(roster["link"]["linkToken"], link_token);
        assert_eq!(roster["members"][0]["viaLink"], true);

        // 共有 URL が有効なら、リンク経由メンバーだけの世代更新にも linkEnvelope が要る。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/rotate"),
            json!({ "hostKey": host_key, "epoch": 2, "envelopes": [] }),
        );
        assert_eq!(st, 400, "{v}");
        assert_eq!(v["error"], "bad_link_envelope");
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/rotate"),
            json!({
                "hostKey": host_key,
                "epoch": 2,
                "envelopes": [],
                "linkEnvelope": fake_link_envelope(&id, 2, &host, 2),
            }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["epoch"], 2);
        assert_eq!(v["keyAccounts"], 0);
        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token, "knownEpoch": 1 }),
        );
        assert_eq!(st, 200);
        assert_eq!(state["epoch"], 2);
        assert_eq!(state["linkEnvelope"]["epoch"], 2);

        // 退出させたアカウントは共有 URL からも再参加できない。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/rotate"),
            json!({
                "hostKey": host_key,
                "epoch": 3,
                "kickMemberId": member_id,
                "envelopes": [],
                "linkEnvelope": fake_link_envelope(&id, 3, &host, 3),
            }),
        );
        assert_eq!(st, 200, "{v}");
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": link_token, "account": peer, "name": "ゲスト" }),
        );
        assert_eq!(st, 403, "{v}");
        assert_eq!(v["error"], "link_banned");

        // 別アカウントは引き続き同じ URL で参加できる。
        let other = "c".repeat(64);
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": link_token, "account": other, "name": "別ゲスト" }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["role"], "listener");
        assert_eq!(v["linkEnvelope"]["epoch"], 3);
    }

    #[test]
    fn share_link_regeneration_invalidates_old_link() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let make = |seed: u8, new_token: bool| {
            call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/share-link"),
                json!({
                    "hostKey": host_key,
                    "epoch": 1,
                    "newToken": new_token,
                    "envelope": fake_link_envelope(&id, 1, &host, seed),
                }),
            )
        };
        let (st, first) = make(1, false);
        assert_eq!(st, 200);
        let old_token = first["linkToken"].as_str().unwrap().to_string();
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": old_token, "account": "b".repeat(64), "name": "接続中" }),
        );
        assert_eq!(st, 200, "{joined}");
        let member_token = joined["memberToken"].as_str().unwrap().to_string();
        let (st, same) = make(2, false);
        assert_eq!(st, 200);
        assert_eq!(same["linkToken"], old_token);
        assert_eq!(same["regenerated"], false);
        let (st, second) = make(3, true);
        assert_eq!(st, 200);
        let new_token = second["linkToken"].as_str().unwrap().to_string();
        assert_ne!(new_token, old_token);
        assert_eq!(second["regenerated"], true);

        // 接続中のリンク参加者は状態ポーリングで新しい linkToken を受け取る(同じリンク鍵で継続)。
        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token, "knownEpoch": 1 }),
        );
        assert_eq!(st, 200, "{state}");
        assert_eq!(state["linkToken"], new_token);

        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": old_token, "account": "d".repeat(64), "name": "旧" }),
        );
        assert_eq!(st, 403, "{v}");
        assert_eq!(v["error"], "link_invalid");
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": new_token, "account": "c".repeat(64), "name": "新" }),
        );
        assert_eq!(st, 200, "{v}");
    }

    #[test]
    fn link_join_and_promotion_respect_seat_limits() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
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
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/share-link"),
            json!({
                "hostKey": host_key,
                "epoch": 1,
                "envelope": fake_link_envelope(&id, 1, &host, 1),
            }),
        );
        assert_eq!(st, 200);
        let (_, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        let link_token = roster["link"]["linkToken"].as_str().unwrap().to_string();
        let peer = "b".repeat(64);
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": link_token, "account": peer, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{joined}");
        let member_id = joined["memberId"].as_str().unwrap().to_string();
        // 話者枠はホスト + 4 人で満杯なので、挙手しても承認できない。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/role"),
            json!({ "hostKey": host_key, "memberId": member_id, "role": "speaker" }),
        );
        assert_eq!(st, 409, "{v}");
        assert_eq!(v["error"], "speaker_full");

        // 30 人ぶんのリスナー招待が埋まると共有 URL からも参加できない。
        let s2 = service();
        let (id2, host_key2) = create(&s2, &host);
        for i in 0..30u8 {
            let mut raw = [0u8; 32];
            raw[0] = 0x80;
            raw[1] = i;
            let acc = hex_encode(&raw);
            let env = fake_envelope(&id2, 1, &host, &acc, i + 20);
            let (st, v) = call(
                &s2,
                "POST",
                &format!("/space/rooms/{id2}/invites"),
                json!({ "hostKey": host_key2, "account": acc, "role": "listener", "name": "L", "envelopes": [env] }),
            );
            assert_eq!(st, 200, "{v}");
        }
        call(
            &s2,
            "POST",
            &format!("/space/rooms/{id2}/share-link"),
            json!({
                "hostKey": host_key2,
                "epoch": 1,
                "envelope": fake_link_envelope(&id2, 1, &host, 1),
            }),
        );
        let (_, roster2) = call(
            &s2,
            "POST",
            &format!("/space/rooms/{id2}/roster"),
            json!({ "hostKey": host_key2 }),
        );
        let link2 = roster2["link"]["linkToken"].as_str().unwrap().to_string();
        let (st, v) = call(
            &s2,
            "POST",
            &format!("/space/rooms/{id2}/join-link"),
            json!({ "link": link2, "account": "f".repeat(64), "name": "満杯" }),
        );
        assert_eq!(st, 409, "{v}");
        assert_eq!(v["error"], "listener_full");
    }

    #[test]
    fn speak_request_promote_demote_and_step_down() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/share-link"),
            json!({
                "hostKey": host_key,
                "epoch": 1,
                "envelope": fake_link_envelope(&id, 1, &host, 1),
            }),
        );
        let (_, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        let link_token = roster["link"]["linkToken"].as_str().unwrap().to_string();
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": link_token, "account": "b".repeat(64), "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{joined}");
        let member_token = joined["memberToken"].as_str().unwrap().to_string();
        let member_id = joined["memberId"].as_str().unwrap().to_string();

        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/speak-request"),
            json!({ "memberToken": member_token, "requested": true }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["requested"], true);
        let (_, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(state["speakRequested"], true);
        let (_, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(roster["speakRequests"][0]["memberId"], member_id);

        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/role"),
            json!({ "hostKey": host_key, "memberId": member_id, "role": "speaker" }),
        );
        assert_eq!(st, 200, "{v}");
        let (_, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(state["role"], "speaker");
        assert_eq!(state["speakRequested"], false);
        let (st, refreshed) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/token"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 200, "{refreshed}");
        assert_eq!(refreshed["role"], "speaker");
        let jwt = decode_jwt_payload(refreshed["livekitToken"].as_str().unwrap());
        assert_eq!(jwt["video"]["canPublish"], true);
        assert_eq!(jwt["video"]["canPublishData"], true);
        let (_, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(roster["speakerSeatsUsed"], 2);
        assert_eq!(roster["listenerSeatsUsed"], 0);

        // スピーカー自身がリスナーに降りる。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/step-down"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 200, "{v}");
        let (_, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(state["role"], "listener");
        let (_, refreshed) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/token"),
            json!({ "memberToken": member_token }),
        );
        let jwt = decode_jwt_payload(refreshed["livekitToken"].as_str().unwrap());
        assert_eq!(jwt["video"]["canPublish"], false);

        // 挙手していないリスナーへのホスト昇格は同意待ちになる。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/role"),
            json!({ "hostKey": host_key, "memberId": member_id, "role": "speaker" }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["role"], "listener");
        assert_eq!(v["promotionRequested"], true);
        let (_, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(state["role"], "listener");
        assert_eq!(state["promoteRequested"], true);
        let (_, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        let row = roster["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["memberId"].as_str() == Some(member_id.as_str()))
            .unwrap();
        assert_eq!(row["promoteRequested"], true);
        // 同意前は話者権限を配らない。
        let (_, refreshed) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/token"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(refreshed["role"], "listener");
        let jwt = decode_jwt_payload(refreshed["livekitToken"].as_str().unwrap());
        assert_eq!(jwt["video"]["canPublish"], false);

        // リスナーが断るとリスナーのまま。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/promote-decline"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["role"], "listener");
        let (_, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(state["promoteRequested"], false);

        // 依頼がないのに accept はできない。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/promote-accept"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 409, "{v}");
        assert_eq!(v["error"], "promotion_not_requested");

        // ホストが依頼を取り消す(リスナーへの role 指定)。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/role"),
            json!({ "hostKey": host_key, "memberId": member_id, "role": "speaker" }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["promotionRequested"], true);
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/role"),
            json!({ "hostKey": host_key, "memberId": member_id, "role": "listener" }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["role"], "listener");
        assert_eq!(v["promotionRequested"], false);

        // 再度依頼し、リスナーが同意するとスピーカーになる。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/role"),
            json!({ "hostKey": host_key, "memberId": member_id, "role": "speaker" }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["promotionRequested"], true);
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/promote-accept"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["role"], "speaker");
        let (_, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(state["role"], "speaker");
        assert_eq!(state["promoteRequested"], false);
        let (_, refreshed) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/token"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(refreshed["role"], "speaker");
        let jwt = decode_jwt_payload(refreshed["livekitToken"].as_str().unwrap());
        assert_eq!(jwt["video"]["canPublish"], true);
        let (_, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(roster["speakerSeatsUsed"], 2);
        assert_eq!(roster["listenerSeatsUsed"], 0);
    }

    #[test]
    fn promotion_consent_rechecks_speaker_capacity() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/share-link"),
            json!({
                "hostKey": host_key,
                "epoch": 1,
                "envelope": fake_link_envelope(&id, 1, &host, 1),
            }),
        );
        let (_, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        let link_token = roster["link"]["linkToken"].as_str().unwrap().to_string();
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": link_token, "account": "b".repeat(64), "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{joined}");
        let member_token = joined["memberToken"].as_str().unwrap().to_string();
        let member_id = joined["memberId"].as_str().unwrap().to_string();

        // 同意待ちにした後で話者枠が埋まると、同意時にも上限を検査して拒否する。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/role"),
            json!({ "hostKey": host_key, "memberId": member_id, "role": "speaker" }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["promotionRequested"], true);
        for i in 0..4u8 {
            let acc = hex_encode(&[0x30 + i; 32]);
            let env = fake_envelope(&id, 1, &host, &acc, i + 1);
            let (st, v) = call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/invites"),
                json!({ "hostKey": host_key, "account": acc, "role": "speaker", "name": "S", "envelopes": [env] }),
            );
            assert_eq!(st, 200, "{v}");
        }
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/promote-accept"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 409, "{v}");
        assert_eq!(v["error"], "speaker_full");
        let (_, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(state["role"], "listener");
        assert_eq!(state["promoteRequested"], false);
    }

    #[test]
    fn cohost_can_manage_speakers_but_not_host_key_actions() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/share-link"),
            json!({
                "hostKey": host_key,
                "epoch": 1,
                "envelope": fake_link_envelope(&id, 1, &host, 1),
            }),
        );
        let (_, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        let link_token = roster["link"]["linkToken"].as_str().unwrap().to_string();
        let join = |account: &str, name: &str| {
            call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/join-link"),
                json!({ "link": link_token, "account": account, "name": name }),
            )
        };
        let (st, b) = join(&"b".repeat(64), "B");
        assert_eq!(st, 200, "{b}");
        let b_token = b["memberToken"].as_str().unwrap().to_string();
        let b_id = b["memberId"].as_str().unwrap().to_string();
        let (st, c) = join(&"c".repeat(64), "C");
        assert_eq!(st, 200, "{c}");
        let c_token = c["memberToken"].as_str().unwrap().to_string();
        let c_id = c["memberId"].as_str().unwrap().to_string();

        // ホストだけが共同ホストを付与できる。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/cohost"),
            json!({ "hostKey": host_key, "memberId": b_id, "enabled": true }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["cohost"], true);
        let (_, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        let row = roster["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["memberId"].as_str() == Some(b_id.as_str()))
            .unwrap();
        assert_eq!(row["cohost"], true);
        let (_, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": b_token }),
        );
        assert_eq!(state["cohost"], true);
        let (_, token) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/token"),
            json!({ "memberToken": b_token }),
        );
        let jwt = decode_jwt_payload(token["livekitToken"].as_str().unwrap());
        let meta: Value = serde_json::from_str(jwt["metadata"].as_str().unwrap()).unwrap();
        assert_eq!(meta["cohost"], true);
        // 共同ホストは話者管理のみで、LiveKit のルーム管理者権限は与えない。
        assert_eq!(jwt["video"]["roomAdmin"], false);

        // 共同ホストは roster と話者管理(memberToken を hostKey フィールドに渡す)を行える。
        // ただし招待トークン・共有 URL のトークンは返さない。
        let (st, cohost_roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": b_token }),
        );
        assert_eq!(st, 200);
        assert!(cohost_roster["invites"].as_array().unwrap().is_empty());
        assert!(cohost_roster["link"].is_null());
        call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/speak-request"),
            json!({ "memberToken": c_token, "requested": true }),
        );
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/role"),
            json!({ "hostKey": b_token, "memberId": c_id, "role": "speaker" }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["role"], "speaker");

        // 鍵ラップ・終了・共同ホスト付与はホストの hostKey が必要。
        for path in ["invites", "share-link", "cohost", "end"] {
            let (st, v) = call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/{path}"),
                json!({ "hostKey": b_token }),
            );
            assert_eq!(st, 403, "{path}: {v}");
            assert_eq!(v["error"], "host_key_invalid", "{path}: {v}");
        }
        // 共同ホストでないメンバーのトークンでは管理 API を使えない。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": c_token }),
        );
        assert_eq!(st, 403, "{v}");
        assert_eq!(v["error"], "host_key_invalid");

        // 取り消すと即座に管理 API が使えなくなる。
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/cohost"),
            json!({ "hostKey": host_key, "memberId": b_id, "enabled": false }),
        );
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["cohost"], false);
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": b_token }),
        );
        assert_eq!(st, 403, "{v}");
        let (_, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": b_token }),
        );
        assert_eq!(state["cohost"], false);
    }

    #[test]
    fn link_leave_frees_seat_and_duplicate_accounts_are_rejected() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, link) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/share-link"),
            json!({
                "hostKey": host_key,
                "epoch": 1,
                "envelope": fake_link_envelope(&id, 1, &host, 1),
            }),
        );
        assert_eq!(st, 200, "{link}");
        let link_token = link["linkToken"].as_str().unwrap().to_string();
        let peer = "b".repeat(64);
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": link_token, "account": peer, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{joined}");
        let member_token = joined["memberToken"].as_str().unwrap().to_string();
        let first_id = joined["memberId"].as_str().unwrap().to_string();
        assert_eq!(joined["viaLink"], true);
        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 200);
        assert_eq!(state["linkToken"], link_token);

        // 同じアカウントが再度参加するときは現在の memberToken を提示したときだけ
        // 許可され、memberId/identity は同じままメンバートークンだけ回る。
        let (st, unauthorized) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": link_token, "account": peer, "name": "ゲスト" }),
        );
        assert_eq!(st, 409, "{unauthorized}");
        assert_eq!(unauthorized["error"], "member_token_required");
        let (st, refreshed) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({
                "link": link_token,
                "account": peer,
                "name": "ゲスト",
                "memberToken": member_token,
            }),
        );
        assert_eq!(st, 200, "{refreshed}");
        assert_eq!(refreshed["memberId"], first_id);
        let refreshed_token = refreshed["memberToken"].as_str().unwrap().to_string();
        assert_ne!(refreshed_token, member_token);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 403);
        // 旧タブの後片付け退出が新しい接続の席を消さない(旧トークンは無効なので no-op)。
        let (st, left) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/leave"),
            json!({ "memberToken": member_token }),
        );
        assert_eq!(st, 200, "{left}");
        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": refreshed_token }),
        );
        assert_eq!(st, 200, "{state}");
        assert_eq!(state["linkToken"], link_token);

        // 現在のトークンで退出すると席が空き、トークンは無効になる。
        let (st, left) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/leave"),
            json!({ "memberToken": refreshed_token }),
        );
        assert_eq!(st, 200, "{left}");
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": refreshed_token }),
        );
        assert_eq!(st, 403);
        let (_, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(roster["listenerSeatsUsed"], 0);

        // 退出後の再参加は新しいメンバーになる。
        let (st, rejoined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": link_token, "account": peer, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{rejoined}");
        assert_ne!(rejoined["memberId"], first_id);
        let rejoined_token = rejoined["memberToken"].as_str().unwrap().to_string();
        // 退出は冪等(退出済みトークンでも成功扱い)。
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/leave"),
            json!({ "memberToken": refreshed_token }),
        );
        assert_eq!(st, 200);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": rejoined_token }),
        );
        assert_eq!(st, 200);

        // 共有 URL から参加済みのアカウントへアカウント招待は作れない。
        let env = fake_envelope(&id, 1, &host, &peer, 5);
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": peer,
                "role": "speaker",
                "name": "ゲスト",
                "envelopes": [env],
            }),
        );
        assert_eq!(st, 409, "{v}");
        assert_eq!(v["error"], "member_link_exists");

        // アカウント招待済みの相手は共有 URL から二重参加できない。
        let invited = "c".repeat(64);
        let env = fake_envelope(&id, 1, &host, &invited, 6);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": invited,
                "role": "listener",
                "name": "招待済み",
                "envelopes": [env],
            }),
        );
        assert_eq!(st, 200);
        let (st, v) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-link"),
            json!({ "link": link_token, "account": invited, "name": "招待済み" }),
        );
        assert_eq!(st, 409, "{v}");
        assert_eq!(v["error"], "invite_exists");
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

    #[test]
    fn envelope_storage_is_bounded_per_room_and_node_wide() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let peer = "b".repeat(64);
        let env = fake_envelope(&id, 1, &host, &peer, 7);

        // ルーム単位: 既に上限まで保管されているルームへは追加できない。
        {
            let mut rooms = s.rooms.lock().unwrap();
            let room = rooms.get_mut(&id).unwrap();
            room.key_envelopes
                .insert("f".repeat(64), vec![Value::Null; MAX_ENVELOPES_PER_ROOM]);
        }
        let (st, body) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": peer,
                "role": "listener",
                "name": "L",
                "envelopes": [env.clone()],
            }),
        );
        assert_eq!(st, 409, "{body}");
        assert_eq!(body["error"], "envelope_capacity");
        {
            let rooms = s.rooms.lock().unwrap();
            assert!(!rooms[&id].invites.contains_key(&peer));
            assert!(!rooms[&id].key_envelopes.contains_key(&peer));
        }

        // ノード全体: 別ルームが全体上限まで使っていれば、新しい保管を拒否する。
        let (id2, _host_key2) = create(&s, &host);
        {
            let mut rooms = s.rooms.lock().unwrap();
            let room = rooms.get_mut(&id).unwrap();
            room.key_envelopes.clear();
            let other = rooms.get_mut(&id2).unwrap();
            other.key_envelopes.insert(
                "e".repeat(64),
                vec![Value::Null; MAX_TOTAL_ENVELOPES],
            );
        }
        let (st, body) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": peer,
                "role": "listener",
                "name": "L",
                "envelopes": [env],
            }),
        );
        assert_eq!(st, 429, "{body}");
        assert_eq!(body["error"], "envelope_capacity");
        let rooms = s.rooms.lock().unwrap();
        assert!(!rooms[&id].invites.contains_key(&peer));
    }

    #[test]
    fn banned_accounts_are_bounded_per_room() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let peer = "b".repeat(64);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": peer,
                "role": "listener",
                "name": "L",
                "envelopes": [fake_envelope(&id, 1, &host, &peer, 7)],
            }),
        );
        assert_eq!(st, 200);
        {
            let mut rooms = s.rooms.lock().unwrap();
            let room = rooms.get_mut(&id).unwrap();
            for i in 0..MAX_BANNED_ACCOUNTS {
                room.banned_accounts.insert(format!("{i:064x}"));
            }
        }
        let (st, body) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/rotate"),
            json!({
                "hostKey": host_key,
                "epoch": 2,
                "kickAccount": peer,
                "envelopes": [],
            }),
        );
        assert_eq!(st, 409, "{body}");
        assert_eq!(body["error"], "ban_capacity");
        let rooms = s.rooms.lock().unwrap();
        assert_eq!(rooms[&id].epoch, 1);
        assert!(rooms[&id].invites.contains_key(&peer));
        assert_eq!(rooms[&id].banned_accounts.len(), MAX_BANNED_ACCOUNTS);
    }

    #[test]
    fn rotation_id_and_link_commitment_roundtrip() {
        let s = service();
        let host = "a".repeat(64);
        let (id, host_key) = create(&s, &host);
        let commit = "c".repeat(64);
        let (st, link) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/share-link"),
            json!({
                "hostKey": host_key,
                "epoch": 1,
                "envelope": fake_link_envelope(&id, 1, &host, 1),
                "commitment": commit,
            }),
        );
        assert_eq!(st, 200, "{link}");
        assert_eq!(link["commitment"], commit);
        let (st, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200);
        assert_eq!(roster["link"]["commitment"], commit);
        assert!(roster["room"]["rotationId"].is_null());

        let rid = "ab".repeat(16);
        let (st, rot) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/rotate"),
            json!({
                "hostKey": host_key,
                "epoch": 2,
                "rotationId": rid,
                "linkEnvelope": fake_link_envelope(&id, 2, &host, 2),
                "linkCommitment": "d".repeat(64),
                "envelopes": [],
            }),
        );
        assert_eq!(st, 200, "{rot}");
        assert_eq!(rot["rotationId"], rid);
        let (st, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200);
        assert_eq!(roster["room"]["rotationId"], rid);
        assert_eq!(roster["link"]["epoch"], 2);
        assert_eq!(roster["link"]["commitment"], "d".repeat(64));

        let (st, bad) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/rotate"),
            json!({
                "hostKey": host_key,
                "epoch": 3,
                "rotationId": "xyz",
                "linkEnvelope": fake_link_envelope(&id, 3, &host, 3),
                "envelopes": [],
            }),
        );
        assert_eq!(st, 400);
        assert_eq!(bad["error"], "bad_rotation_id");
        let (st, bad) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/share-link"),
            json!({
                "hostKey": host_key,
                "epoch": 2,
                "envelope": fake_link_envelope(&id, 2, &host, 4),
                "commitment": "not-hex",
            }),
        );
        assert_eq!(st, 400);
        assert_eq!(bad["error"], "bad_link_commitment");
    }

    #[test]
    fn public_spaces_listing_and_join_request_flow() {
        let s = service();
        let host = "a".repeat(64);
        let guest = "b".repeat(64);
        let guest2 = "c".repeat(64);
        let (id, host_key) = create(&s, &host);

        // 作成直後は非公開で一覧に出ない。
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200);
        assert!(list["rooms"].as_array().unwrap().is_empty());

        // 公開設定はホスト権限が必要。
        let (st, bad) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": "d".repeat(64), "public": true }),
        );
        assert_eq!(st, 403);
        assert_eq!(bad["error"], "host_key_invalid");

        let (st, updated) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": &host_key, "public": true }),
        );
        assert_eq!(st, 200, "{updated}");
        assert_eq!(updated["public"], true);
        assert_eq!(updated["room"]["public"], true);
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200);
        let rooms = list["rooms"].as_array().unwrap();
        assert_eq!(rooms.len(), 1);
        assert_eq!(rooms[0]["id"], id);
        assert_eq!(rooms[0]["hostName"], "ホスト");
        assert_eq!(rooms[0]["maxListeners"], MAX_LISTENERS);

        // 非公開化すると一覧から消え、保留中のリクエストも失効する。
        let (st, req) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": &guest, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{req}");
        let request_id = req["requestId"].as_str().unwrap().to_string();
        let token = req["token"].as_str().unwrap().to_string();
        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &request_id, "token": "0".repeat(48) }),
        );
        assert_eq!(st, 403);
        assert_eq!(status["error"], "bad_request_token");
        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &request_id, "token": &token }),
        );
        assert_eq!(st, 200);
        assert_eq!(status["status"], "pending");

        // ホストはトークンを含まない保留一覧を取得できる。
        let (st, requests) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-requests"),
            json!({ "hostKey": &host_key }),
        );
        assert_eq!(st, 200, "{requests}");
        let items = requests["requests"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["account"], guest);
        assert!(items[0].get("token").is_none());

        // 招待を作らずに承認はできない。
        let (st, bad) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": &host_key,
                "requestId": &request_id,
                "action": "approve",
                "inviteToken": "f".repeat(48),
            }),
        );
        assert_eq!(st, 400);
        assert_eq!(bad["error"], "invite_invalid");

        // ホストがリスナー招待を作って承認すると、依頼者だけが結果と招待トークンを得る。
        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": &host_key,
                "account": &guest,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 7)],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let invite_token = inv["inviteToken"].as_str().unwrap().to_string();
        let (st, resolved) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": &host_key,
                "requestId": &request_id,
                "action": "approve",
                "inviteToken": &invite_token,
            }),
        );
        assert_eq!(st, 200, "{resolved}");
        assert_eq!(resolved["status"], "approved");
        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &request_id, "token": &token }),
        );
        assert_eq!(st, 200);
        assert_eq!(status["status"], "approved");
        assert_eq!(status["inviteToken"], invite_token);
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite_token, "account": &guest }),
        );
        assert_eq!(st, 200, "{joined}");
        assert_eq!(joined["role"], "listener");

        // 拒否したリクエストは denied になる。
        let (st, req2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": &guest2, "name": "ゲスト2" }),
        );
        assert_eq!(st, 200, "{req2}");
        let request_id2 = req2["requestId"].as_str().unwrap().to_string();
        let token2 = req2["token"].as_str().unwrap().to_string();
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": &host_key,
                "requestId": &request_id2,
                "action": "deny",
            }),
        );
        assert_eq!(st, 200);
        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &request_id2, "token": &token2 }),
        );
        assert_eq!(st, 200);
        assert_eq!(status["status"], "denied");

        // 非公開化で一覧から消え、未処理のリクエストは失効する。
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": &host_key, "public": false }),
        );
        assert_eq!(st, 200);
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200);
        assert!(list["rooms"].as_array().unwrap().is_empty());
        let (st, req3) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": &guest2, "name": "ゲスト2" }),
        );
        assert_eq!(st, 403);
        assert_eq!(req3["error"], "not_public");
    }

    #[test]
    fn approved_join_request_survives_public_off_until_fetched() {
        let s = service();
        let host = "a".repeat(64);
        let guest = "b".repeat(64);
        let pending_guest = "c".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": &host_key, "public": true }),
        );
        assert_eq!(st, 200);

        let (st, req) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": &guest, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{req}");
        let request_id = req["requestId"].as_str().unwrap().to_string();
        let token = req["token"].as_str().unwrap().to_string();
        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": &host_key,
                "account": &guest,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 7)],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let invite_token = inv["inviteToken"].as_str().unwrap().to_string();
        let (st, resolved) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": &host_key,
                "requestId": &request_id,
                "action": "approve",
                "inviteToken": &invite_token,
            }),
        );
        assert_eq!(st, 200, "{resolved}");

        let (st, pending) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": &pending_guest, "name": "保留ゲスト" }),
        );
        assert_eq!(st, 200, "{pending}");
        let pending_id = pending["requestId"].as_str().unwrap().to_string();
        let pending_token = pending["token"].as_str().unwrap().to_string();

        // 非公開化すると未処理は消えるが、承認済みは依頼者が取得できる。
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": &host_key, "public": false }),
        );
        assert_eq!(st, 200);
        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &request_id, "token": &token }),
        );
        assert_eq!(st, 200);
        assert_eq!(status["status"], "approved");
        assert_eq!(status["inviteToken"], invite_token);
        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &pending_id, "token": &pending_token }),
        );
        assert_eq!(st, 200);
        assert_eq!(status["status"], "expired");
    }

    #[test]
    fn join_request_replacement_and_eviction_protect_approved() {
        let s = service();
        let host = "a".repeat(64);
        let guest = "b".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": &host_key, "public": true }),
        );
        assert_eq!(st, 200);

        let (st, req) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": &guest, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{req}");
        let request_id = req["requestId"].as_str().unwrap().to_string();
        let token = req["token"].as_str().unwrap().to_string();
        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": &host_key,
                "account": &guest,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 7)],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let invite_token = inv["inviteToken"].as_str().unwrap().to_string();
        let (st, resolved) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": &host_key,
                "requestId": &request_id,
                "action": "approve",
                "inviteToken": &invite_token,
            }),
        );
        assert_eq!(st, 200, "{resolved}");

        // 同じアカウントの再送で承認済みは消えず、新しい未処理が追加される。
        let (st, again) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": &guest, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{again}");
        let again_id = again["requestId"].as_str().unwrap().to_string();
        assert_ne!(again_id, request_id);
        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &request_id, "token": &token }),
        );
        assert_eq!(st, 200);
        assert_eq!(status["status"], "approved");
        assert_eq!(status["inviteToken"], invite_token);

        // 上限まで埋めても、追い出しは未処理から行い承認済みは残す。
        for i in 0..30u32 {
            let account = format!("{:064x}", 0x1000 + i);
            let (st, r) = call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/join-request"),
                json!({ "account": account, "name": "ゲスト" }),
            );
            assert_eq!(st, 200, "{r}");
        }
        let extra = format!("{:064x}", 0x2000u32);
        let (st, extra_req) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": extra, "name": "追加" }),
        );
        assert_eq!(st, 200, "{extra_req}");
        let extra_id = extra_req["requestId"].as_str().unwrap().to_string();
        let extra_token = extra_req["token"].as_str().unwrap().to_string();

        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &request_id, "token": &token }),
        );
        assert_eq!(st, 200);
        assert_eq!(status["status"], "approved");
        assert_eq!(status["inviteToken"], invite_token);
        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &extra_id, "token": &extra_token }),
        );
        assert_eq!(st, 200);
        assert_eq!(status["status"], "pending");
        // 追い出しは未処理から1件だけ。承認済みは残り、未処理は 32 - 1 件になる。
        let (st, listed) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-requests"),
            json!({ "hostKey": &host_key }),
        );
        assert_eq!(st, 200, "{listed}");
        assert_eq!(
            listed["requests"].as_array().unwrap().len(),
            MAX_JOIN_REQUESTS_PER_ROOM - 1
        );
    }

    #[test]
    fn pending_join_request_survives_same_account_resend() {
        let s = service();
        let host = "a".repeat(64);
        let guest = "b".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": &host_key, "public": true }),
        );
        assert_eq!(st, 200);
        let (st, first) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": &guest, "name": "先客" }),
        );
        assert_eq!(st, 200, "{first}");
        let first_id = first["requestId"].as_str().unwrap().to_string();
        let first_token = first["token"].as_str().unwrap().to_string();
        let (st, second) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": &guest, "name": "再送" }),
        );
        assert_eq!(st, 200, "{second}");
        let second_id = second["requestId"].as_str().unwrap().to_string();
        let second_token = second["token"].as_str().unwrap().to_string();
        assert_ne!(first_id, second_id);
        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &first_id, "token": &first_token }),
        );
        assert_eq!(st, 200);
        assert_eq!(status["status"], "pending");

        // ホスト一覧は重複を1件にまとめる。
        let (st, listed) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-requests"),
            json!({ "hostKey": &host_key }),
        );
        assert_eq!(st, 200, "{listed}");
        let rows = listed["requests"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let shown_id = rows[0]["requestId"].as_str().unwrap();
        assert!(shown_id == first_id || shown_id == second_id);

        // 最初の1件を承認すると、再送で増えた未処理も同じ結果になる。
        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": &host_key,
                "account": &guest,
                "role": "listener",
                "name": "先客",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 7)],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let invite_token = inv["inviteToken"].as_str().unwrap().to_string();
        let (st, resolved) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": &host_key,
                "requestId": &first_id,
                "action": "approve",
                "inviteToken": &invite_token,
            }),
        );
        assert_eq!(st, 200, "{resolved}");
        for (request_id, token) in [(&first_id, &first_token), (&second_id, &second_token)] {
            let (st, status) = call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/join-request-status"),
                json!({ "requestId": request_id, "token": token }),
            );
            assert_eq!(st, 200);
            assert_eq!(status["status"], "approved");
            assert_eq!(status["inviteToken"], invite_token);
        }
    }

    #[test]
    fn public_leave_releases_invite_and_allows_fresh_rejoin() {
        let s = service();
        let host = "a".repeat(64);
        let guest = "b".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, host_join) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-host"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200, "{host_join}");
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": host_key, "public": true }),
        );
        assert_eq!(st, 200);

        let (st, req) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": guest, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{req}");
        let request_id = req["requestId"].as_str().unwrap().to_string();
        let request_token = req["token"].as_str().unwrap().to_string();
        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": guest,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 7)],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let invite_token = inv["inviteToken"].as_str().unwrap().to_string();
        let (st, resolved) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": host_key,
                "requestId": &request_id,
                "action": "approve",
                "inviteToken": &invite_token,
            }),
        );
        assert_eq!(st, 200, "{resolved}");
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite_token, "account": guest }),
        );
        assert_eq!(st, 200, "{joined}");
        let first_member_id = joined["memberId"].as_str().unwrap().to_string();
        let first_member_token = joined["memberToken"].as_str().unwrap().to_string();

        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200, "{list}");
        assert_eq!(list["rooms"][0]["speakerSeatsUsed"], 1);
        assert_eq!(list["rooms"][0]["listenerSeatsUsed"], 1);

        // 退出ボタン以外の画面移動でクライアントが送る /leave を想定。
        let (st, left) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/leave"),
            json!({ "memberToken": &first_member_token }),
        );
        assert_eq!(st, 200, "{left}");
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": &first_member_token }),
        );
        assert_eq!(st, 403);
        // 公開参加の招待は退出で解放され、古い招待リンクは使えない。
        let (st, old_invite) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite_token, "account": guest }),
        );
        assert_eq!(st, 403, "{old_invite}");
        assert_eq!(old_invite["error"], "invite_invalid");
        let (st, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200, "{roster}");
        assert_eq!(roster["listenerSeatsUsed"], 0);
        assert!(roster["invites"].as_array().unwrap().is_empty());
        assert!(roster["members"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["account"] != guest));
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200, "{list}");
        assert_eq!(list["rooms"][0]["speakerSeatsUsed"], 1);
        assert_eq!(list["rooms"][0]["listenerSeatsUsed"], 0);
        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &request_id, "token": &request_token }),
        );
        assert_eq!(st, 200, "{status}");
        assert_eq!(status["status"], "expired");

        // 再参加は新しいリクエストと承認でやり直せる。
        let (st, req2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": guest, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{req2}");
        let request2_id = req2["requestId"].as_str().unwrap().to_string();
        let request2_token = req2["token"].as_str().unwrap().to_string();
        let (st, inv2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": guest,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 8)],
                "keepJoinedRole": true,
            }),
        );
        assert_eq!(st, 200, "{inv2}");
        let invite2 = inv2["inviteToken"].as_str().unwrap().to_string();
        assert_ne!(invite2, invite_token);
        let (st, resolved2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": host_key,
                "requestId": &request2_id,
                "action": "approve",
                "inviteToken": &invite2,
            }),
        );
        assert_eq!(st, 200, "{resolved2}");
        let (st, status2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &request2_id, "token": &request2_token }),
        );
        assert_eq!(st, 200, "{status2}");
        assert_eq!(status2["status"], "approved");
        assert_eq!(status2["inviteToken"], invite2);
        let (st, rejoined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite2, "account": guest }),
        );
        assert_eq!(st, 200, "{rejoined}");
        assert_ne!(rejoined["memberId"], first_member_id);
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200, "{list}");
        assert_eq!(list["rooms"][0]["speakerSeatsUsed"], 1);
        assert_eq!(list["rooms"][0]["listenerSeatsUsed"], 1);
    }

    #[test]
    fn public_ghost_speaker_rejoin_keeps_role_and_rotates_token() {
        let s = service();
        let host = "a".repeat(64);
        let guest = "b".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-host"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": host_key, "public": true }),
        );
        assert_eq!(st, 200);

        let (st, req) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": guest, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{req}");
        let request_id = req["requestId"].as_str().unwrap().to_string();
        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": guest,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 7)],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let invite_token = inv["inviteToken"].as_str().unwrap().to_string();
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": host_key,
                "requestId": &request_id,
                "action": "approve",
                "inviteToken": &invite_token,
            }),
        );
        assert_eq!(st, 200);
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite_token, "account": guest }),
        );
        assert_eq!(st, 200, "{joined}");
        let guest_id = joined["memberId"].as_str().unwrap().to_string();
        let old_token = joined["memberToken"].as_str().unwrap().to_string();

        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/speak-request"),
            json!({ "memberToken": &old_token, "requested": true }),
        );
        assert_eq!(st, 200);
        let (st, promoted) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/role"),
            json!({ "hostKey": host_key, "memberId": &guest_id, "role": "speaker" }),
        );
        assert_eq!(st, 200, "{promoted}");
        assert_eq!(promoted["role"], "speaker");
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200, "{list}");
        assert_eq!(list["rooms"][0]["speakerSeatsUsed"], 2);
        assert_eq!(list["rooms"][0]["listenerSeatsUsed"], 0);

        // タブ終了などで /leave が届かず話者メンバーが残った状態でも、公開参加
        // リクエストは受付自体を拒否する(所有証明が無く、アカウント ID だけで
        // 既存メンバーの招待トークン・セッションを第三者へ渡さない)。
        let (st, req2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": guest, "name": "ゲスト" }),
        );
        assert_eq!(st, 409, "{req2}");
        assert_eq!(req2["error"], "already_member");
        let (st, locked) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": guest,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 9)],
            }),
        );
        assert_eq!(st, 409, "{locked}");
        assert_eq!(locked["error"], "member_role_locked");
        let (st, inv2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": guest,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 9)],
                "keepJoinedRole": true,
            }),
        );
        assert_eq!(st, 200, "{inv2}");
        assert_eq!(inv2["role"], "speaker");
        let invite2 = inv2["inviteToken"].as_str().unwrap().to_string();
        assert_eq!(invite2, invite_token);
        // ホストの再招待(元の招待トークンを使い回す)なら既存話者として再接続できる。
        let (st, rejoined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite2, "account": guest }),
        );
        assert_eq!(st, 200, "{rejoined}");
        assert_eq!(rejoined["role"], "speaker");
        assert_eq!(rejoined["memberId"], guest_id);
        let new_token = rejoined["memberToken"].as_str().unwrap().to_string();
        assert_ne!(new_token, old_token);
        // 再接続前のトークンは無効(旧タブの後片付けが新しい席を消さない)。
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": &old_token }),
        );
        assert_eq!(st, 403);
        let (st, state) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": &new_token }),
        );
        assert_eq!(st, 200, "{state}");
        assert_eq!(state["role"], "speaker");

        // 新しいアカウントへの話者招待では公開参加の承認を迂回できない。
        let other = "c".repeat(64);
        let (st, req3) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": other, "name": "別ゲスト" }),
        );
        assert_eq!(st, 200, "{req3}");
        let request3_id = req3["requestId"].as_str().unwrap().to_string();
        let (st, speaker_inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": other,
                "role": "speaker",
                "name": "別ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &other, 10)],
            }),
        );
        assert_eq!(st, 200, "{speaker_inv}");
        let speaker_token = speaker_inv["inviteToken"].as_str().unwrap().to_string();
        let (st, bad) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": host_key,
                "requestId": &request3_id,
                "action": "approve",
                "inviteToken": &speaker_token,
            }),
        );
        assert_eq!(st, 400, "{bad}");
        assert_eq!(bad["error"], "invite_role_invalid");

        // 話者として公開参加したメンバーの退出でもメンバーと招待を解放する。
        let (st, left) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/leave"),
            json!({ "memberToken": &new_token }),
        );
        assert_eq!(st, 200, "{left}");
        let (st, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200, "{roster}");
        assert!(roster["invites"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["account"] != guest));
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200, "{list}");
        assert_eq!(list["rooms"][0]["speakerSeatsUsed"], 1);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite2, "account": guest }),
        );
        assert_eq!(st, 403);
    }

    #[test]
    fn leave_removes_host_and_manual_invite_member_and_rotates_tokens() {
        let s = service();
        let host = "a".repeat(64);
        let guest = "b".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": host_key, "public": true }),
        );
        assert_eq!(st, 200);
        let (st, h1) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-host"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200, "{h1}");
        let h1_token = h1["memberToken"].as_str().unwrap().to_string();
        // ホスト再入室でもメンバートークンをローテーションする。
        let (st, h2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-host"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200, "{h2}");
        assert_eq!(h2["memberId"], h1["memberId"]);
        let h2_token = h2["memberToken"].as_str().unwrap().to_string();
        assert_ne!(h2_token, h1_token);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/state"),
            json!({ "memberToken": &h1_token }),
        );
        assert_eq!(st, 403);

        // ホストが退出するとホスト席も実際に空く。
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/leave"),
            json!({ "memberToken": &h2_token }),
        );
        assert_eq!(st, 200);
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200, "{list}");
        assert_eq!(list["rooms"][0]["speakerSeatsUsed"], 0);
        let (st, h3) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-host"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200, "{h3}");
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200, "{list}");
        assert_eq!(list["rooms"][0]["speakerSeatsUsed"], 1);

        // アカウント指定の招待は退出後も残り、同じ招待で再入室できる。
        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": host_key,
                "account": guest,
                "role": "speaker",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 11)],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let invite_token = inv["inviteToken"].as_str().unwrap().to_string();
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite_token, "account": guest }),
        );
        assert_eq!(st, 200, "{joined}");
        let joined_id = joined["memberId"].as_str().unwrap().to_string();
        let joined_token = joined["memberToken"].as_str().unwrap().to_string();
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200, "{list}");
        assert_eq!(list["rooms"][0]["speakerSeatsUsed"], 2);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/leave"),
            json!({ "memberToken": &joined_token }),
        );
        assert_eq!(st, 200);
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200, "{list}");
        assert_eq!(list["rooms"][0]["speakerSeatsUsed"], 1);
        let (st, roster) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/roster"),
            json!({ "hostKey": host_key }),
        );
        assert_eq!(st, 200, "{roster}");
        let invite_row = roster["invites"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["account"] == guest)
            .cloned()
            .expect("manual invite should remain");
        assert_eq!(invite_row["joined"], false);
        assert_eq!(invite_row["inviteToken"], invite_token);
        let (st, again) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite_token, "account": guest }),
        );
        assert_eq!(st, 200, "{again}");
        assert_ne!(again["memberId"], joined_id);
        assert_eq!(again["role"], "speaker");
        let (st, list) = call(&s, "GET", "/space/public", json!({}));
        assert_eq!(st, 200, "{list}");
        assert_eq!(list["rooms"][0]["speakerSeatsUsed"], 2);
    }

    #[test]
    fn ended_rooms_do_not_count_toward_account_limit() {
        let s = service();
        let host = "a".repeat(64);
        let mut rooms = Vec::new();
        for _ in 0..MAX_ROOMS_PER_ACCOUNT {
            rooms.push(create(&s, &host));
        }
        let (st, blocked) = call(
            &s,
            "POST",
            "/space/rooms",
            json!({ "title": "上限", "hostAccount": &host, "hostName": "ホスト" }),
        );
        assert_eq!(st, 429);
        assert_eq!(blocked["error"], "room_account_limit");
        for (id, host_key) in &rooms {
            let (st, ended) = call(
                &s,
                "POST",
                &format!("/space/rooms/{id}/end"),
                json!({ "hostKey": host_key }),
            );
            assert_eq!(st, 200, "{ended}");
        }
        let (st, created) = call(
            &s,
            "POST",
            "/space/rooms",
            json!({ "title": "次", "hostAccount": &host, "hostName": "ホスト" }),
        );
        assert_eq!(st, 200, "{created}");
    }

    #[test]
    fn cancel_invite_removes_only_unreferenced_invite() {
        let s = service();
        let host = "a".repeat(64);
        let peer = "b".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": &host_key,
                "account": &peer,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &peer, 12)],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let token = inv["inviteToken"].as_str().unwrap().to_string();

        // ホスト権限の無い取り消しとトークン不一致では何も消さない。
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invite-cancel"),
            json!({ "hostKey": "c".repeat(64), "account": &peer, "inviteToken": &token }),
        );
        assert_eq!(st, 403);
        let (st, wrong) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invite-cancel"),
            json!({ "hostKey": &host_key, "account": &peer, "inviteToken": "0".repeat(48) }),
        );
        assert_eq!(st, 200);
        assert_eq!(wrong["removed"], false);

        let (st, removed) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invite-cancel"),
            json!({ "hostKey": &host_key, "account": &peer, "inviteToken": &token }),
        );
        assert_eq!(st, 200, "{removed}");
        assert_eq!(removed["removed"], true);
        {
            let rooms = s.rooms.lock().unwrap();
            let room = rooms.get(&id).unwrap();
            assert!(!room.invites.contains_key(&peer));
            assert!(!room.key_envelopes.contains_key(&peer));
        }
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &token, "account": &peer }),
        );
        assert_eq!(st, 403);
        assert_eq!(joined["error"], "invite_invalid");

        // 承認済みの参加リクエストが参照している招待は消さない。
        let (st, inv2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": &host_key,
                "account": &peer,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &peer, 13)],
            }),
        );
        assert_eq!(st, 200, "{inv2}");
        let token2 = inv2["inviteToken"].as_str().unwrap().to_string();
        {
            let mut rooms = s.rooms.lock().unwrap();
            let room = rooms.get_mut(&id).unwrap();
            room.join_requests.insert(
                "req1".into(),
                JoinRequest {
                    id: "req1".into(),
                    token: "d".repeat(48),
                    account: peer.clone(),
                    name: "ゲスト".into(),
                    avatar: String::new(),
                    created_at: 0,
                    expires_at: u64::MAX,
                    invite_token: Some(token2.clone()),
                    denied: false,
                },
            );
        }
        let (st, kept) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invite-cancel"),
            json!({ "hostKey": &host_key, "account": &peer, "inviteToken": &token2 }),
        );
        assert_eq!(st, 200, "{kept}");
        assert_eq!(kept["removed"], false);
        {
            let rooms = s.rooms.lock().unwrap();
            let room = rooms.get(&id).unwrap();
            assert!(room.invites.contains_key(&peer));
            assert!(room.key_envelopes.contains_key(&peer));
        }
    }

    #[test]
    fn approved_join_request_token_survives_invite_recreate() {
        let s = service();
        let host = "a".repeat(64);
        let guest = "b".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, _) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/public"),
            json!({ "hostKey": host_key, "public": true }),
        );
        assert_eq!(st, 200);

        let (st, req) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request"),
            json!({ "account": guest, "name": "ゲスト" }),
        );
        assert_eq!(st, 200, "{req}");
        let request_id = req["requestId"].as_str().unwrap().to_string();
        let request_token = req["token"].as_str().unwrap().to_string();

        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": &host_key,
                "account": &guest,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 7)],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let invite_token = inv["inviteToken"].as_str().unwrap().to_string();
        let (st, resolved) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-resolve"),
            json!({
                "hostKey": &host_key,
                "requestId": &request_id,
                "action": "approve",
                "inviteToken": &invite_token,
            }),
        );
        assert_eq!(st, 200, "{resolved}");
        {
            let rooms = s.rooms.lock().unwrap();
            let room = rooms.get(&id).unwrap();
            assert!(room.invites.get(&guest).unwrap().via_public);
        }

        // 未参加のまま別の招待作成(再発行)が走っても、承認済みリクエストが
        // 参照するトークンは差し替わらない。
        let (st, inv2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": &host_key,
                "account": &guest,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &guest, 8)],
            }),
        );
        assert_eq!(st, 200, "{inv2}");
        assert_eq!(inv2["inviteToken"], invite_token);

        let (st, status) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join-request-status"),
            json!({ "requestId": &request_id, "token": &request_token }),
        );
        assert_eq!(st, 200, "{status}");
        assert_eq!(status["status"], "approved");
        assert_eq!(status["inviteToken"], invite_token);

        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite_token, "account": &guest }),
        );
        assert_eq!(st, 200, "{joined}");
        let member_token = joined["memberToken"].as_str().unwrap().to_string();

        // via_public も維持されているので、退出時に招待・リクエストが解放される。
        let (st, left) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/leave"),
            json!({ "memberToken": &member_token }),
        );
        assert_eq!(st, 200, "{left}");
        {
            let rooms = s.rooms.lock().unwrap();
            let room = rooms.get(&id).unwrap();
            assert!(!room.invites.contains_key(&guest));
            assert!(!room.key_envelopes.contains_key(&guest));
            assert!(room
                .join_requests
                .values()
                .all(|q| q.invite_token.as_deref() != Some(invite_token.as_str())));
        }
        let (st, old_join) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &invite_token, "account": &guest }),
        );
        assert_eq!(st, 403, "{old_join}");
        assert_eq!(old_join["error"], "invite_invalid");
    }

    #[test]
    fn join_request_only_reference_keeps_token_without_marking_via_public() {
        let s = service();
        let host = "a".repeat(64);
        let peer = "b".repeat(64);
        let (id, host_key) = create(&s, &host);
        let (st, inv) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": &host_key,
                "account": &peer,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &peer, 12)],
            }),
        );
        assert_eq!(st, 200, "{inv}");
        let token1 = inv["inviteToken"].as_str().unwrap().to_string();
        {
            let mut rooms = s.rooms.lock().unwrap();
            let room = rooms.get_mut(&id).unwrap();
            room.join_requests.insert(
                "req1".into(),
                JoinRequest {
                    id: "req1".into(),
                    token: "d".repeat(48),
                    account: peer.clone(),
                    name: "ゲスト".into(),
                    avatar: String::new(),
                    created_at: 0,
                    expires_at: u64::MAX,
                    invite_token: Some(token1.clone()),
                    denied: false,
                },
            );
        }

        let (st, inv2) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/invites"),
            json!({
                "hostKey": &host_key,
                "account": &peer,
                "role": "listener",
                "name": "ゲスト",
                "envelopes": [fake_envelope(&id, 1, &host, &peer, 13)],
            }),
        );
        assert_eq!(st, 200, "{inv2}");
        assert_eq!(inv2["inviteToken"], token1);
        {
            let rooms = s.rooms.lock().unwrap();
            let room = rooms.get(&id).unwrap();
            // 手動招待をリクエストが参照しているだけの場合は公開承認扱いにしない。
            assert!(!room.invites.get(&peer).unwrap().via_public);
        }
        let (st, joined) = call(
            &s,
            "POST",
            &format!("/space/rooms/{id}/join"),
            json!({ "invite": &token1, "account": &peer }),
        );
        assert_eq!(st, 200, "{joined}");
    }
}
