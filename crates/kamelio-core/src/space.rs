//! 音声スペースのルーム鍵を参加端末へラップするための暗号プリミティブ。
//!
//! ルーム鍵(32 バイト)はブラウザで生成し、サーバーには平文で渡さない。
//! 配布するときは参加先アカウントの検証済み端末リストに載っている各端末の
//! X25519 公開鍵 (IKX) と ML-KEM-1024 カプセル化鍵へハイブリッド KEM で
//! カプセル化し、HKDF-SHA-256 でラップ鍵を導出して Camellia-256/GCM で
//! 暗号化する。文脈(ルーム ID・世代・送信者・受信者・端末 ID)は HKDF と
//! AAD の両方へ束縛するため、別ルーム・別世代・別端末への付け替えは復号
//! できない。
//!
//! ここには署名検証を含めない。ラップ文の送信者認証(ホスト端末の
//! Ed25519 + ML-DSA-65 署名)はエンジン側で、検証済み端末リストの
//! 署名鍵を照合してから `open_room_key` を呼ぶ。

use crate::error::{CoreError, CoreResult};
use crate::keys::{AccountId, DeviceId, DeviceKeys, DevicePublicKeys};
use kamelio_crypto::aead;
use kamelio_crypto::hkdf::derive_key32;
use kamelio_crypto::mlkem::{MlKemEncapsulationKey, CT_LEN};
use kamelio_crypto::x25519::{X25519PublicKey, X25519StaticSecret};
use zeroize::Zeroizing;

/// ルーム鍵の長さ(バイト)。AES-256-GCM の鍵としてそのまま使う。
pub const ROOM_KEY_LEN: usize = 32;
/// ルーム鍵ラップのドメイン分離ラベル。
pub const KEY_WRAP_DOMAIN: &str = "kamelio-space-key-wrap-v1";
/// ホスト端末がラップ文へ付ける署名ラベル。
pub const KEY_WRAP_SIGN_LABEL: &str = "kamelio-space-key-wrap-sig-v1";
/// 共有 URL(リンク)用にルーム鍵を包むときのドメイン分離ラベル。
pub const LINK_KEY_WRAP_DOMAIN: &str = "kamelio-space-link-key-wrap-v1";
/// 共有 URL 用ラップ文のアルゴリズム識別子(サーバーも形状検査に使う)。
/// 実際の鍵導出は 32 バイトの高エントロピー乱数に対する HKDF-SHA256 + Camellia-256/GCM。
/// `pwhkdf` は導入時の歴史的な名前で、既存クライアント/ノードとの互換のため変更しない
/// (識別子は形状確認のための表示で、暗号上の束縛は AEAD の文脈が担う)。
pub const LINK_WRAP_ALG: &str = "pwhkdf-sha256-camellia256gcm-v1";

const NONCE_LEN: usize = 12;

/// 1 端末ぶんのラップ済みルーム鍵。`ciphertext` は Camellia-256/GCM の
/// `暗号文 || 16 バイトタグ`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomKeyWrap {
    pub epk: [u8; 32],
    pub pq_ct: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// 共有 URL のリンク秘密(URL のフラグメントにだけ置く)で包んだルーム鍵。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkKeyWrap {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

fn push_len_prefixed(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// HKDF と AAD に使う文脈を正準化する。
/// すべての可変長値に長さを付けるので、連結の曖昧さは生じない。
pub fn key_wrap_context(
    room_id: &str,
    epoch: u64,
    sender: &AccountId,
    recipient: &AccountId,
    device: &DeviceId,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + room_id.len());
    push_len_prefixed(&mut out, KEY_WRAP_DOMAIN.as_bytes());
    push_len_prefixed(&mut out, room_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(sender);
    out.extend_from_slice(recipient);
    out.extend_from_slice(device);
    out
}

fn derive_wrap_key(
    context: &[u8],
    x_shared: &[u8; 32],
    pq_shared: &[u8; 32],
) -> CoreResult<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(x_shared);
    ikm.extend_from_slice(pq_shared);
    let salt = kamelio_crypto::hash::sha256(context);
    derive_key32(Some(&salt), &ikm, KEY_WRAP_DOMAIN, context).map_err(CoreError::Crypto)
}

/// 受信端末の公開鍵へルーム鍵をラップする。
/// `context` は `key_wrap_context` で作った正準文脈と完全に一致していること。
pub fn seal_room_key(
    recipient: &DevicePublicKeys,
    context: &[u8],
    room_key: &[u8; ROOM_KEY_LEN],
) -> CoreResult<RoomKeyWrap> {
    if recipient.pq_encapsulation.len() != CT_LEN {
        return Err(CoreError::MalformedObject("space recipient pq key"));
    }
    let pk = MlKemEncapsulationKey::from_bytes(&recipient.pq_encapsulation)
        .map_err(CoreError::Crypto)?;
    let ephemeral = X25519StaticSecret::generate();
    let x_shared = ephemeral
        .diffie_hellman(&recipient.ikx)
        .map_err(CoreError::Crypto)?;
    let (pq_ct, pq_shared) = pk.encapsulate();
    let wrap_key = derive_wrap_key(context, &x_shared, &pq_shared)?;
    let nonce: [u8; NONCE_LEN] = kamelio_crypto::rng::random_bytes();
    let ciphertext =
        aead::encrypt(&wrap_key, &nonce, context, room_key).map_err(CoreError::Crypto)?;
    Ok(RoomKeyWrap {
        epk: ephemeral.public_key().to_bytes(),
        pq_ct,
        nonce,
        ciphertext,
    })
}

/// 自分の端末鍵でラップ済みルーム鍵を開く。文脈が一致しない・改ざん・
/// 別端末向けのいずれも失敗する。
pub fn open_room_key(
    device: &DeviceKeys,
    context: &[u8],
    wrap: &RoomKeyWrap,
) -> CoreResult<Zeroizing<[u8; ROOM_KEY_LEN]>> {
    if wrap.pq_ct.len() != CT_LEN || wrap.ciphertext.len() != ROOM_KEY_LEN + aead::TAG_LEN {
        return Err(CoreError::MalformedObject("space key wrap"));
    }
    let epk = X25519PublicKey::from_bytes(wrap.epk);
    let x_shared = device
        .ikx_secret()
        .diffie_hellman(&epk)
        .map_err(CoreError::Crypto)?;
    let pq_shared = device
        .pq_secret()
        .decapsulate(&wrap.pq_ct)
        .map_err(CoreError::Crypto)?;
    let wrap_key = derive_wrap_key(context, &x_shared, &pq_shared)?;
    let plain = Zeroizing::new(
        aead::decrypt(&wrap_key, &wrap.nonce, context, &wrap.ciphertext)
            .map_err(CoreError::Crypto)?,
    );
    if plain.len() != ROOM_KEY_LEN {
        return Err(CoreError::MalformedObject("space room key length"));
    }
    let mut key = Zeroizing::new([0u8; ROOM_KEY_LEN]);
    key.copy_from_slice(&plain);
    Ok(key)
}

/// 共有 URL 用の文脈。ルーム ID・世代・ホストアカウントを束縛する。
pub fn link_key_context(room_id: &str, epoch: u64, sender: &AccountId) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + room_id.len());
    push_len_prefixed(&mut out, LINK_KEY_WRAP_DOMAIN.as_bytes());
    push_len_prefixed(&mut out, room_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(sender);
    out
}

fn derive_link_wrap_key(
    context: &[u8],
    link_secret: &[u8; 32],
) -> CoreResult<Zeroizing<[u8; 32]>> {
    let salt = kamelio_crypto::hash::sha256(context);
    derive_key32(Some(&salt), link_secret, LINK_KEY_WRAP_DOMAIN, context).map_err(CoreError::Crypto)
}

/// 共有 URL のリンク秘密(32 バイト)でルーム鍵を包む。
/// リンク秘密は URL のフラグメントにだけ置き、ノードへは送らない。
/// `context` は `link_key_context` で作った正準文脈と一致していること。
pub fn seal_room_key_for_link(
    link_secret: &[u8; 32],
    context: &[u8],
    room_key: &[u8; ROOM_KEY_LEN],
) -> CoreResult<LinkKeyWrap> {
    let wrap_key = derive_link_wrap_key(context, link_secret)?;
    let nonce: [u8; NONCE_LEN] = kamelio_crypto::rng::random_bytes();
    let ciphertext =
        aead::encrypt(&wrap_key, &nonce, context, room_key).map_err(CoreError::Crypto)?;
    Ok(LinkKeyWrap { nonce, ciphertext })
}

/// 共有 URL のリンク秘密で包まれたルーム鍵を開く。
/// 文脈が一致しない・改ざんされたラップ文は失敗する。
pub fn open_room_key_for_link(
    link_secret: &[u8; 32],
    context: &[u8],
    wrap: &LinkKeyWrap,
) -> CoreResult<Zeroizing<[u8; ROOM_KEY_LEN]>> {
    if wrap.ciphertext.len() != ROOM_KEY_LEN + aead::TAG_LEN {
        return Err(CoreError::MalformedObject("space link key wrap"));
    }
    let wrap_key = derive_link_wrap_key(context, link_secret)?;
    let plain = Zeroizing::new(
        aead::decrypt(&wrap_key, &wrap.nonce, context, &wrap.ciphertext)
            .map_err(CoreError::Crypto)?,
    );
    if plain.len() != ROOM_KEY_LEN {
        return Err(CoreError::MalformedObject("space link room key length"));
    }
    let mut key = Zeroizing::new([0u8; ROOM_KEY_LEN]);
    key.copy_from_slice(&plain);
    Ok(key)
}

/// パディングなし base64url。JSON でバイナリを運ぶための小さな実装。
pub fn b64u_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | data[i + 2] as u32;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let n = (data[i] as u32) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
        }
        2 => {
            let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

/// パディングなし base64url をデコードする。長さ・文字種・余分なビットを厳格に拒否する。
pub fn b64u_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if bytes.len() % 4 == 1 {
        return None;
    }
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let n = (val(bytes[i])? << 18)
            | (val(bytes[i + 1])? << 12)
            | (val(bytes[i + 2])? << 6)
            | val(bytes[i + 3])?;
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    match bytes.len() - i {
        0 => {}
        2 => {
            let a = val(bytes[i])?;
            let b = val(bytes[i + 1])?;
            if b & 0x0f != 0 {
                return None;
            }
            out.push(((a << 2) | (b >> 4)) as u8);
        }
        3 => {
            let a = val(bytes[i])?;
            let b = val(bytes[i + 1])?;
            let c = val(bytes[i + 2])?;
            if c & 0x03 != 0 {
                return None;
            }
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
        }
        _ => return None,
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::DeviceKeys;

    fn keys() -> (DeviceKeys, DevicePublicKeys) {
        let dk = DeviceKeys::generate(1);
        let pk = dk.public_keys();
        (dk, pk)
    }

    fn ctx(room: &str, epoch: u64, a: &AccountId, b: &AccountId, dev: &DeviceId) -> Vec<u8> {
        key_wrap_context(room, epoch, a, b, dev)
    }

    #[test]
    fn wrap_roundtrip_and_context_binding() {
        let sender = [1u8; 32];
        let recipient = [2u8; 32];
        let (dk, pk) = keys();
        let dev = dk.device_id();
        let key = [9u8; 32];
        let wrap = seal_room_key(&pk, &ctx("room1", 1, &sender, &recipient, &dev), &key).unwrap();
        let opened =
            open_room_key(&dk, &ctx("room1", 1, &sender, &recipient, &dev), &wrap).unwrap();
        assert_eq!(*opened, key);

        for bad in [
            ctx("room2", 1, &sender, &recipient, &dev),
            ctx("room1", 2, &sender, &recipient, &dev),
            ctx("room1", 1, &[3u8; 32], &recipient, &dev),
            ctx("room1", 1, &sender, &[4u8; 32], &dev),
            ctx("room1", 1, &sender, &recipient, &[7u8; 16]),
        ] {
            assert!(open_room_key(&dk, &bad, &wrap).is_err());
        }
    }

    #[test]
    fn wrong_device_cannot_open() {
        let sender = [1u8; 32];
        let recipient = [2u8; 32];
        let (dk, pk) = keys();
        let dev = dk.device_id();
        let wrap = seal_room_key(&pk, &ctx("r", 1, &sender, &recipient, &dev), &[5u8; 32]).unwrap();
        let other = DeviceKeys::generate(2);
        assert!(open_room_key(&other, &ctx("r", 1, &sender, &recipient, &dev), &wrap).is_err());
    }

    #[test]
    fn tampered_wrap_rejected() {
        let sender = [1u8; 32];
        let recipient = [2u8; 32];
        let (dk, pk) = keys();
        let dev = dk.device_id();
        let context = ctx("r", 1, &sender, &recipient, &dev);
        let wrap = seal_room_key(&pk, &context, &[5u8; 32]).unwrap();
        let mut bad = wrap.clone();
        bad.ciphertext[0] ^= 1;
        assert!(open_room_key(&dk, &context, &bad).is_err());
        let mut bad = wrap.clone();
        bad.epk[0] ^= 1;
        assert!(open_room_key(&dk, &context, &bad).is_err());
    }

    #[test]
    fn link_wrap_roundtrip_and_context_binding() {
        let sender = [1u8; 32];
        let secret = [7u8; 32];
        let key = [9u8; 32];
        let ctx = link_key_context("room-link", 1, &sender);
        let wrap = seal_room_key_for_link(&secret, &ctx, &key).unwrap();
        let opened = open_room_key_for_link(&secret, &ctx, &wrap).unwrap();
        assert_eq!(*opened, key);

        for bad in [
            link_key_context("room-other", 1, &sender),
            link_key_context("room-link", 2, &sender),
            link_key_context("room-link", 1, &[2u8; 32]),
        ] {
            assert!(open_room_key_for_link(&secret, &bad, &wrap).is_err());
        }
        assert!(open_room_key_for_link(&[8u8; 32], &ctx, &wrap).is_err());
        let mut tampered = wrap.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(open_room_key_for_link(&secret, &ctx, &tampered).is_err());
    }

    #[test]
    fn base64url_roundtrip_and_strictness() {
        for len in [0usize, 1, 2, 3, 4, 5, 31, 32, 33, 100] {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let enc = b64u_encode(&data);
            assert!(!enc.contains('='));
            assert_eq!(b64u_decode(&enc).unwrap(), data);
        }
        assert!(b64u_decode("A").is_none());
        assert!(b64u_decode("AB").is_none());
        assert!(b64u_decode("AA==").is_none());
        assert!(b64u_decode("+/").is_none());
    }
}
