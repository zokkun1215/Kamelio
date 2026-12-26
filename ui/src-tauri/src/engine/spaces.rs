//! 音声スペースのルーム鍵ラップ(端末宛て)コマンド。
//!
//! ホスト端末が 32 バイトのルーム鍵を生成し(クライアント側)、招待する相手の
//! 検証済み端末リストに載っている各端末の X25519 + ML-KEM-1024 公開鍵へ
//! ラップする。ラップ文にはホスト端末の Ed25519 + ML-DSA-65 署名を付け、
//! 受け取った端末はホストの検証済み端末リストで署名を確かめてから開く。
//!
//! サーバー(ノード)へ渡すのはラップ文だけ。ルーム鍵も端末秘密鍵もノードへ
//! 送らない。署名鍵は `Client::account().device().signing_key()`。

use super::*;
use kamelio_core::keys::{device_id_of, DevicePublicKeys};
use kamelio_core::space::{
    b64u_decode, b64u_encode, key_wrap_context, link_key_context, open_room_key,
    open_room_key_for_link, seal_room_key, seal_room_key_for_link, LinkKeyWrap, RoomKeyWrap,
    KEY_WRAP_SIGN_LABEL, LINK_WRAP_ALG,
};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

/// ノードのルーム API と同じアルゴリズム識別子。
const KEY_WRAP_ALG: &str = "x25519-mlkem1024-camellia256gcm-v1";
const ROOM_ID_MAX: usize = 32;
const MAX_ENVELOPES: usize = 16;

fn valid_room_id(room: &str) -> bool {
    (8..=ROOM_ID_MAX).contains(&room.len())
        && room.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn valid_account_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit())
}

/// 署名対象の正準文字列。`device` は宛先端末、`signer` は署名したホスト端末。
/// 値はすべて固定形式(16 進・base64url・10 進)なので改行を含まず、
/// 連結の曖昧さはない。
#[allow(clippy::too_many_arguments)]
fn wrap_canonical(
    room: &str,
    epoch: u64,
    sender: &str,
    account: &str,
    device: &str,
    signer: &str,
    epk: &str,
    kem: &str,
    nonce: &str,
    ct: &str,
) -> String {
    format!(
        "{alg}\n1\n{room}\n{epoch}\n{sender}\n{account}\n{device}\n{signer}\n{epk}\n{kem}\n{nonce}\n{ct}",
        alg = KEY_WRAP_ALG
    )
}

/// 検証済み端末リストを取得する。全候補ノードから期限内の検証済みリストを集め、
/// 最大 version のものを返す(古いリストで失効端末へ鍵を包まない)。失敗理由は詳細を
/// 漏らさず短く返す。
fn fetch_peer_device_list(
    state: &AppState,
    account: &AccountId,
) -> Result<kamelio_core::objects::DeviceList, String> {
    let own = own_node_addrs(state);
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let (nodes, route) = state
        .app_data
        .lock()
        .map(|d| (effective_nodes(&d, &own), NetRoute::from_data(&d)))
        .map_err(|_| "lock poisoned".to_string())?;
    if nodes.is_empty() {
        return Err("接続できるノードがありません".into());
    }
    // 届かないノードを次々に待ち続けて WASM のコマンドキューを塞がないよう、
    // 端末リスト探索全体に時間予算を設ける。
    let deadline = crate::platform::monotonic_ms().saturating_add(20_000);
    let mut last_err = "相手の端末リストを取得できませんでした".to_string();
    let mut best: Option<kamelio_core::objects::DeviceList> = None;
    for addr in nodes {
        if crate::platform::monotonic_ms() >= deadline {
            if best.is_none() {
                last_err = "端末リストの取得がタイムアウトしました".into();
            }
            break;
        }
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let mut conn = match connect_node(state, &addr, route) {
            Ok(c) => c,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        match fetch_device_list_fresh(state, &mut conn, account, gen) {
            Ok(Some((list, _root_vk))) => {
                if now() >= list.expires_at {
                    last_err = "相手の端末リストの有効期限が切れています".into();
                    continue;
                }
                if list.account != *account {
                    last_err = "相手の端末リストが照合できません".into();
                    continue;
                }
                if list.devices.is_empty() {
                    last_err = "相手の端末が登録されていません".into();
                    continue;
                }
                if best
                    .as_ref()
                    .is_none_or(|cur| list.version > cur.version)
                {
                    best = Some(list);
                }
            }
            Ok(None) => {
                last_err = "相手の端末リストが見つかりません".into();
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err("account switched".into());
    }
    match best {
        Some(list) => Ok(list),
        None => Err(last_err),
    }
}

#[allow(clippy::too_many_arguments)]
fn envelope_from_device(
    recipient: &DevicePublicKeys,
    room: &str,
    epoch: u64,
    sender_hex: &str,
    account_hex: &str,
    sender: &AccountId,
    recipient_account: &AccountId,
    signer_device: &[u8; 16],
    room_key: &[u8; 32],
) -> Result<(String, Value), String> {
    let device_id = recipient.device_id();
    let device_hex = hex_encode(&device_id);
    let signer_hex = hex_encode(signer_device);
    let context = key_wrap_context(room, epoch, sender, recipient_account, &device_id);
    let wrap = seal_room_key(recipient, &context, room_key)
        .map_err(|_| "鍵ラップを作成できませんでした".to_string())?;
    let epk = b64u_encode(&wrap.epk);
    let kem = b64u_encode(&wrap.pq_ct);
    let nonce = b64u_encode(&wrap.nonce);
    let ct = b64u_encode(&wrap.ciphertext);
    let canonical = wrap_canonical(
        room,
        epoch,
        sender_hex,
        account_hex,
        &device_hex,
        &signer_hex,
        &epk,
        &kem,
        &nonce,
        &ct,
    );
    Ok((
        canonical,
        json!({
            "v": 1,
            "alg": KEY_WRAP_ALG,
            "room": room,
            "epoch": epoch,
            "sender": sender_hex,
            "account": account_hex,
            "device": device_hex,
            "signer": signer_hex,
            "epk": epk,
            "kem": kem,
            "nonce": nonce,
            "ct": ct,
        }),
    ))
}

/// ルーム鍵を招待相手の全端末へラップし、ホスト端末鍵で署名した JSON 配列を返す。
///
/// `key_hex` は 64 桁 16 進。呼び出し側は結果を `POST /space/rooms/:id/invites`
/// または `/rotate` の `envelopes` にそのまま載せる。
#[tauri::command(async)]
pub fn space_seal_room_key(
    room_id: String,
    epoch: u64,
    mut key_hex: String,
    account_hex: String,
    state: tauri::State<AppState>,
) -> Result<String, String> {
    let result = (|| -> Result<String, String> {
        if !valid_room_id(&room_id) {
            return Err("スペース ID が不正です".into());
        }
        if epoch == 0 {
            return Err("世代が不正です".into());
        }
        if !valid_account_hex(&account_hex) {
            return Err("招待相手のアカウント ID が不正です".into());
        }
        let account_hex = account_hex.to_ascii_lowercase();
        let mut key_bytes = Zeroizing::new(hex_decode(&key_hex).ok_or("ルーム鍵の形式が不正です")?);
        if key_bytes.len() != 32 {
            return Err("ルーム鍵の形式が不正です".into());
        }
        let mut room_key = Zeroizing::new([0u8; 32]);
        room_key.copy_from_slice(&key_bytes);
        key_bytes.zeroize();

        let recipient_account = hex_to_account(&account_hex).ok_or("アカウント ID が不正です")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let (sender_hex, sender, signer_device) = with_client(&state, |c| {
            Ok((
                hex_encode(&c.account().account_id()),
                c.account().account_id(),
                c.account().device().device_id(),
            ))
        })?;
        let list = fetch_peer_device_list(&state, &recipient_account)?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("アカウントが切り替わったため中断しました".into());
        }
        if list.devices.len() > MAX_ENVELOPES {
            return Err("相手の端末数が多すぎます".into());
        }
        let mut prepared: Vec<(String, Value)> = Vec::with_capacity(list.devices.len());
        for entry in &list.devices {
            let vk = HybridVerifyingKey::from_bytes(&entry.verify_key)
                .map_err(|_| "端末の検証鍵が不正です".to_string())?;
            if device_id_of(&vk) != entry.device_id {
                return Err("端末の検証鍵と端末 ID が一致しません".into());
            }
            let recipient = DevicePublicKeys {
                verify: vk,
                ikx: X25519PublicKey::from_bytes(entry.ikx_public),
                pq_encapsulation: entry.pq_encapsulation.clone(),
                created_epoch: entry.added_epoch,
            };
            prepared.push(envelope_from_device(
                &recipient,
                &room_id,
                epoch,
                &sender_hex,
                &account_hex,
                &sender,
                &recipient_account,
                &signer_device,
                &room_key,
            )?);
        }
        with_client(&state, |c| {
            if c.account().account_id() != sender {
                return Err("アカウントが切り替わったため中断しました".to_string());
            }
            let signing = c.account().device().signing_key();
            for (_, env) in prepared.iter_mut() {
                let canonical = wrap_canonical(
                    env["room"].as_str().unwrap_or(""),
                    env["epoch"].as_u64().unwrap_or(0),
                    env["sender"].as_str().unwrap_or(""),
                    env["account"].as_str().unwrap_or(""),
                    env["device"].as_str().unwrap_or(""),
                    env["signer"].as_str().unwrap_or(""),
                    env["epk"].as_str().unwrap_or(""),
                    env["kem"].as_str().unwrap_or(""),
                    env["nonce"].as_str().unwrap_or(""),
                    env["ct"].as_str().unwrap_or(""),
                );
                let sig = signing
                    .sign(KEY_WRAP_SIGN_LABEL, canonical.as_bytes())
                    .map_err(|_| "鍵ラップへの署名に失敗しました".to_string())?;
                env["sig"] = Value::String(b64u_encode(&sig.to_bytes()));
            }
            Ok(())
        })?;
        let out: Vec<Value> = prepared.into_iter().map(|(_, v)| v).collect();
        serde_json::to_string(&out).map_err(|_| "鍵ラップを書き出せません".to_string())
    })();
    key_hex.zeroize();
    result
}

/// `space_seal_room_key` が作ったラップ文のうち自分宛てのものを、ホスト端末の
/// 検証済み端末リストで署名確認してから開き、ルーム鍵を 64 桁 16 進で返す。
#[tauri::command(async)]
pub fn space_open_room_key(
    room_id: String,
    epoch: u64,
    host_account_hex: String,
    envelopes_json: String,
    state: tauri::State<AppState>,
) -> Result<String, String> {
    if !valid_room_id(&room_id) {
        return Err("スペース ID が不正です".into());
    }
    if epoch == 0 || !valid_account_hex(&host_account_hex) {
        return Err("鍵ラップの指定が不正です".into());
    }
    let host_account_hex = host_account_hex.to_ascii_lowercase();
    // 1 アカウントあたり最大 16 端末ぶん(1 件約 7 KB)を超える応答は受け付けない。
    const MAX_ENVELOPES_JSON_BYTES: usize = 160 * 1024;
    if envelopes_json.len() > MAX_ENVELOPES_JSON_BYTES {
        return Err("鍵ラップの数が多すぎます".into());
    }
    let values: Vec<Value> = serde_json::from_str(&envelopes_json)
        .map_err(|_| "鍵ラップを解釈できません".to_string())?;
    if values.len() > MAX_ENVELOPES {
        return Err("鍵ラップの数が多すぎます".into());
    }
    let host_account =
        hex_to_account(&host_account_hex).ok_or("ホストのアカウント ID が不正です")?;
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let (own_account, own_account_hex, own_device_id) = with_client(&state, |c| {
        Ok((
            c.account().account_id(),
            hex_encode(&c.account().account_id()),
            c.account().device().device_id(),
        ))
    })?;
    let own_device_hex = hex_encode(&own_device_id);

    // 自分宛て・このルーム・この世代のラップだけを候補にする。
    let mut candidate: Option<Value> = None;
    for v in values {
        let obj = match v.as_object() {
            Some(o) => o,
            None => continue,
        };
        if obj.get("v").and_then(Value::as_u64) == Some(1)
            && obj.get("alg").and_then(Value::as_str) == Some(KEY_WRAP_ALG)
            && obj.get("room").and_then(Value::as_str) == Some(room_id.as_str())
            && obj.get("epoch").and_then(Value::as_u64) == Some(epoch)
            && obj.get("sender").and_then(Value::as_str) == Some(host_account_hex.as_str())
            && obj.get("account").and_then(Value::as_str) == Some(own_account_hex.as_str())
            && obj.get("device").and_then(Value::as_str) == Some(own_device_hex.as_str())
        {
            candidate = Some(v);
            break;
        }
    }
    let Some(Value::Object(env)) = candidate else {
        // 招待が作られたあとにリンクした端末などでは、その端末宛てのラップが無い。
        // 回復にはホスト側の作(再招待または鍵の世代更新で端末リストを取り直す)が要る。
        return Err(
            "この端末宛てのルーム鍵がありません。招待の発行後に追加した端末では開けないため、ホストに再招待を依頼してください"
                .into(),
        );
    };
    let field = |name: &str, max: usize| -> Result<String, String> {
        env.get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= max)
            .map(str::to_string)
            .ok_or_else(|| "鍵ラップの形式が不正です".to_string())
    };
    let sender_hex = field("sender", 64)?;
    let account_hex = field("account", 64)?;
    let device_hex = field("device", 32)?;
    let signer_hex = field("signer", 32)?;
    let epk = field("epk", 64)?;
    let kem = field("kem", 2400)?;
    let nonce = field("nonce", 24)?;
    let ct = field("ct", 80)?;
    let sig = field("sig", 6000)?;
    let epk_b = b64u_decode(&epk)
        .filter(|b| b.len() == 32)
        .ok_or("鍵ラップの形式が不正です")?;
    let kem_b = b64u_decode(&kem)
        .filter(|b| b.len() == 1568)
        .ok_or("鍵ラップの形式が不正です")?;
    let nonce_b = b64u_decode(&nonce)
        .filter(|b| b.len() == 12)
        .ok_or("鍵ラップの形式が不正です")?;
    let ct_b = b64u_decode(&ct)
        .filter(|b| b.len() == 48)
        .ok_or("鍵ラップの形式が不正です")?;
    let sig_b = b64u_decode(&sig)
        .filter(|b| b.len() == 3373)
        .ok_or("鍵ラップの署名が不正です")?;
    let sig = kamelio_core::hybrid::HybridSignature::from_bytes(&sig_b)
        .map_err(|_| "鍵ラップの署名が不正です".to_string())?;
    let device_bytes = hex_decode(&device_hex)
        .filter(|b| b.len() == 16)
        .ok_or("鍵ラップの端末 ID が不正です")?;
    let mut device_id = [0u8; 16];
    device_id.copy_from_slice(&device_bytes);
    let signer_bytes = hex_decode(&signer_hex)
        .filter(|b| b.len() == 16)
        .ok_or("鍵ラップの署名端末 ID が不正です")?;
    let mut signer_id = [0u8; 16];
    signer_id.copy_from_slice(&signer_bytes);
    let recipient_account = hex_to_account(&account_hex).ok_or("鍵ラップのアカウントが不正です")?;
    if recipient_account != own_account || device_id != own_device_id {
        return Err("鍵ラップの宛先がこの端末と一致しません".into());
    }

    // ホストの検証済み端末リストで、ラップ文の署名鍵が現役端末のものであることを確かめる。
    let list = fetch_peer_device_list(&state, &host_account)?;
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err("アカウントが切り替わったため中断しました".into());
    }
    let entry = list
        .devices
        .iter()
        .find(|d| d.device_id == signer_id)
        .ok_or("ホストの端末リストに署名端末がありません")?;
    let host_vk = HybridVerifyingKey::from_bytes(&entry.verify_key)
        .map_err(|_| "ホストの端末鍵が不正です".to_string())?;
    if device_id_of(&host_vk) != signer_id {
        return Err("ホストの端末鍵と端末 ID が一致しません".into());
    }
    let canonical = wrap_canonical(
        &room_id,
        epoch,
        &sender_hex,
        &account_hex,
        &device_hex,
        &signer_hex,
        &epk,
        &kem,
        &nonce,
        &ct,
    );
    host_vk
        .verify(KEY_WRAP_SIGN_LABEL, canonical.as_bytes(), &sig)
        .map_err(|_| "鍵ラップの署名を確認できません".to_string())?;

    let mut wrap_epk = [0u8; 32];
    wrap_epk.copy_from_slice(&epk_b);
    let mut wrap_nonce = [0u8; 12];
    wrap_nonce.copy_from_slice(&nonce_b);
    let wrap = RoomKeyWrap {
        epk: wrap_epk,
        pq_ct: kem_b,
        nonce: wrap_nonce,
        ciphertext: ct_b,
    };
    let context = key_wrap_context(
        &room_id,
        epoch,
        &host_account,
        &recipient_account,
        &device_id,
    );
    let key_hex = with_client(&state, |c| {
        if c.account().account_id() != own_account
            || c.account().device().device_id() != own_device_id
        {
            return Err("アカウントが切り替わったため中断しました".to_string());
        }
        let key = open_room_key(c.account().device(), &context, &wrap)
            .map_err(|_| "ルーム鍵を復号できませんでした".to_string())?;
        Ok(hex_encode(&*key))
    })?;
    Ok(key_hex)
}

fn valid_link_secret_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit())
}

fn parse_link_secret(mut text: String) -> Result<Zeroizing<[u8; 32]>, String> {
    let result = (|| {
        if !valid_link_secret_hex(&text) {
            return Err("共有リンクの鍵の形式が不正です".to_string());
        }
        let bytes = Zeroizing::new(
            hex_decode(&text).ok_or_else(|| "共有リンクの鍵の形式が不正です".to_string())?,
        );
        if bytes.len() != 32 {
            return Err("共有リンクの鍵の形式が不正です".into());
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&bytes);
        Ok(out)
    })();
    text.zeroize();
    result
}

fn link_envelope_json(
    room: &str,
    epoch: u64,
    sender_hex: &str,
    link_secret: &[u8; 32],
    room_key: &[u8; 32],
) -> Result<Value, String> {
    let sender = hex_to_account(sender_hex).ok_or_else(|| "ホストのアカウント ID が不正です".to_string())?;
    let context = link_key_context(room, epoch, &sender);
    let wrap = seal_room_key_for_link(link_secret, &context, room_key)
        .map_err(|_| "共有リンク用の鍵ラップを作成できませんでした".to_string())?;
    Ok(json!({
        "v": 1,
        "alg": LINK_WRAP_ALG,
        "room": room,
        "epoch": epoch,
        "sender": sender_hex,
        "nonce": b64u_encode(&wrap.nonce),
        "ct": b64u_encode(&wrap.ciphertext),
    }))
}

fn open_link_envelope_json(
    room: &str,
    epoch: u64,
    host_account_hex: &str,
    link_secret: &[u8; 32],
    envelope: &Value,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let obj = envelope
        .as_object()
        .ok_or_else(|| "共有リンク用の鍵ラップの形式が不正です".to_string())?;
    if obj.get("v").and_then(Value::as_u64) != Some(1)
        || obj.get("alg").and_then(Value::as_str) != Some(LINK_WRAP_ALG)
        || obj.get("room").and_then(Value::as_str) != Some(room)
        || obj.get("epoch").and_then(Value::as_u64) != Some(epoch)
        || obj.get("sender").and_then(Value::as_str) != Some(host_account_hex)
    {
        return Err("共有リンク用の鍵ラップがこのルーム・世代と一致しません".into());
    }
    let nonce = obj
        .get("nonce")
        .and_then(Value::as_str)
        .and_then(b64u_decode)
        .filter(|b| b.len() == 12)
        .ok_or_else(|| "共有リンク用の鍵ラップの形式が不正です".to_string())?;
    let ct = obj
        .get("ct")
        .and_then(Value::as_str)
        .and_then(b64u_decode)
        .filter(|b| b.len() == 48)
        .ok_or_else(|| "共有リンク用の鍵ラップの形式が不正です".to_string())?;
    let sender = hex_to_account(host_account_hex).ok_or_else(|| "ホストのアカウント ID が不正です".to_string())?;
    let mut wrap_nonce = [0u8; 12];
    wrap_nonce.copy_from_slice(&nonce);
    let wrap = LinkKeyWrap {
        nonce: wrap_nonce,
        ciphertext: ct,
    };
    let context = link_key_context(room, epoch, &sender);
    let key = open_room_key_for_link(link_secret, &context, &wrap)
        .map_err(|_| "共有リンク用のルーム鍵を復号できませんでした".to_string())?;
    Ok(key)
}

/// ルーム鍵を共有 URL 用のリンク秘密で包み、ノードへ預けるラップ文を返す。
///
/// 呼び出し側は結果を `POST /space/rooms/:id/share-link` または `/rotate` の
/// `linkEnvelope` に載せる。リンク秘密そのものはノードへ送らない。
#[tauri::command(async)]
pub fn space_seal_room_key_for_link(
    room_id: String,
    epoch: u64,
    mut key_hex: String,
    mut link_secret_hex: String,
    state: tauri::State<AppState>,
) -> Result<String, String> {
    let secret = parse_link_secret(link_secret_hex.clone());
    link_secret_hex.zeroize();
    let result = (|| {
        if !valid_room_id(&room_id) {
            return Err("スペース ID が不正です".into());
        }
        if epoch == 0 {
            return Err("世代が不正です".into());
        }
        let secret = secret?;
        let key_bytes = Zeroizing::new(hex_decode(&key_hex).ok_or("ルーム鍵の形式が不正です")?);
        if key_bytes.len() != 32 {
            return Err("ルーム鍵の形式が不正です".into());
        }
        let mut room_key = Zeroizing::new([0u8; 32]);
        room_key.copy_from_slice(&key_bytes);
        let sender_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
        let env = link_envelope_json(&room_id, epoch, &sender_hex, &secret, &room_key)?;
        serde_json::to_string(&env).map_err(|_| "共有リンク用の鍵ラップを書き出せません".to_string())
    })();
    key_hex.zeroize();
    result
}

/// 共有 URL のリンク秘密で包まれたラップ文を検証して開き、ルーム鍵を 16 進で返す。
/// リンク秘密は URL のフラグメントから受け取り、ノードへは送らない。
#[tauri::command(async)]
pub fn space_open_room_key_for_link(
    room_id: String,
    epoch: u64,
    host_account_hex: String,
    mut link_secret_hex: String,
    envelope_json: String,
) -> Result<String, String> {
    let secret = parse_link_secret(link_secret_hex.clone());
    link_secret_hex.zeroize();
    (|| {
        if !valid_room_id(&room_id) {
            return Err("スペース ID が不正です".into());
        }
        if epoch == 0 || !valid_account_hex(&host_account_hex) {
            return Err("共有リンク用の鍵ラップの指定が不正です".into());
        }
        const MAX_LINK_ENVELOPE_BYTES: usize = 4096;
        if envelope_json.len() > MAX_LINK_ENVELOPE_BYTES {
            return Err("共有リンク用の鍵ラップが大きすぎます".into());
        }
        let secret = secret?;
        let host_account_hex = host_account_hex.to_ascii_lowercase();
        let value: Value = serde_json::from_str(&envelope_json)
            .map_err(|_| "共有リンク用の鍵ラップを解釈できません".to_string())?;
        let key = open_link_envelope_json(
            &room_id,
            epoch,
            &host_account_hex,
            &secret,
            &value,
        )?;
        Ok(hex_encode(&*key))
    })()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_envelope_roundtrip_and_binding() {
        let host = hex_encode(&[0xaa; 32]);
        let secret = [0x33; 32];
        let key = [0x44; 32];
        let env = link_envelope_json("room-link-1", 1, &host, &secret, &key).unwrap();
        assert_eq!(env["alg"], LINK_WRAP_ALG);
        assert_eq!(
            &*open_link_envelope_json("room-link-1", 1, &host, &secret, &env).unwrap(),
            &key
        );
        assert!(open_link_envelope_json("room-link-2", 1, &host, &secret, &env).is_err());
        assert!(open_link_envelope_json("room-link-1", 2, &host, &secret, &env).is_err());
        assert!(open_link_envelope_json("room-link-1", 1, &host, &[0x55; 32], &env).is_err());
        let mut tampered = env.clone();
        let ct = tampered["ct"].as_str().unwrap().to_string();
        let mut bytes = b64u_decode(&ct).unwrap();
        bytes[0] ^= 0x01;
        tampered["ct"] = Value::String(b64u_encode(&bytes));
        assert!(open_link_envelope_json("room-link-1", 1, &host, &secret, &tampered).is_err());
    }


    #[test]
    fn wrap_canonical_is_unambiguous() {
        let a = wrap_canonical("room-a", 1, "s", "a", "d", "g", "e", "k", "n", "c");
        let b = wrap_canonical("room-a", 2, "s", "a", "d", "g", "e", "k", "n", "c");
        assert_ne!(a, b);
        assert!(a.starts_with(KEY_WRAP_ALG));
        let c = wrap_canonical("room-a", 1, "s", "a", "d", "h", "e", "k", "n", "c");
        assert_ne!(a, c);
    }

    #[test]
    fn room_id_validation() {
        assert!(valid_room_id("abcdef012345"));
        assert!(!valid_room_id("short"));
        assert!(!valid_room_id("bad/slash12345"));
        assert!(!valid_room_id(&"a".repeat(33)));
    }
}
