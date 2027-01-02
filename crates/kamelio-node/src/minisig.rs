//! minisign 署名の検証器(kamelio-node の安全なバイナリ更新用)。
//!
//! 既存のデスクトップ自動更新と同じ公式 minisign 公開鍵を内蔵し、
//! `minisign -S` (`ED`: BLAKE2b-512 プリハッシュ) と Tauri signer (`Ed`: 生 Ed25519)
//! の両方の署名形式を外部ツール不要で検証する。未信頼入力で panic しない。

use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature, VerifyingKey};

/// 既定の公式リリース minisign 公開鍵(旧デスクトップ updater 鍵。ui/src-tauri/tauri.conf.json
/// の updater pubkey と同一)。ビルド時に `KAMELIO_NODE_MINISIGN_PUBKEY` が与えられていない場合に使う。
/// Key ID: A1E8583DBE2B723F
pub const DEFAULT_MINISIGN_PUBKEY: &str =
    "RWQ/ciu+PVjooVPy1WwApKXwIlDm9wX2cZ+2h8aJ78LCWkhTjWcmuPHm";

/// ビルド時に埋め込む公開鍵(公開情報なので秘密ではない)。未設定・空文字なら既定鍵。
const INJECTED_MINISIGN_PUBKEY: &str = match option_env!("KAMELIO_NODE_MINISIGN_PUBKEY") {
    Some(value) => value,
    None => "",
};

/// 実行時に使うノード用 minisign 公開鍵。デスクトップ updater の鍵とは別のノード署名鍵へ
/// 切り替えるときは、ワークフローのリポジトリ変数 `KAMELIO_NODE_MINISIGN_PUBKEY` に公開鍵を
/// 設定してビルドする(未設定なら `DEFAULT_MINISIGN_PUBKEY` のままで後方互換)。
const fn resolve_minisign_pubkey(injected: &'static str) -> &'static str {
    if injected.is_empty() {
        DEFAULT_MINISIGN_PUBKEY
    } else {
        injected
    }
}

pub const OFFICIAL_MINISIGN_PUBKEY: &str = resolve_minisign_pubkey(INJECTED_MINISIGN_PUBKEY);

/// 厳格な標準 Base64 デコーダ(パディング付き/なし両対応、不正文字は Err)。
fn decode_base64(input: &str) -> Result<Vec<u8>, &'static str> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || clean.len() % 4 == 1 {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let val = |b: u8| -> Result<u8, &'static str> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 character"),
        }
    };
    let mut i = 0;
    while i < clean.len() {
        let rem = clean.len() - i;
        if rem == 2 {
            let a = val(clean[i])?;
            let b = val(clean[i + 1])?;
            out.push((a << 2) | (b >> 4));
            break;
        }
        if rem == 3 {
            let a = val(clean[i])?;
            let b = val(clean[i + 1])?;
            let c = val(clean[i + 2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            break;
        }
        let c0 = clean[i];
        let c1 = clean[i + 1];
        let c2 = clean[i + 2];
        let c3 = clean[i + 3];
        let a = val(c0)?;
        let b = val(c1)?;
        out.push((a << 2) | (b >> 4));
        if c2 == b'=' {
            if c3 != b'=' || i + 4 != clean.len() {
                return Err("invalid base64 padding");
            }
            break;
        }
        let c = val(c2)?;
        out.push((b << 4) | (c >> 2));
        if c3 == b'=' {
            if i + 4 != clean.len() {
                return Err("invalid base64 padding");
            }
            break;
        }
        let d = val(c3)?;
        out.push((c << 6) | d);
        i += 4;
    }
    Ok(out)
}

/// minisign 公開鍵をパースし `(key_id, VerifyingKey)` を返す。
/// 2 行形式(`untrusted comment: ...\n<base64>`)でも、base64 1 行だけでも受け付ける。
pub fn parse_pubkey(raw: &str) -> Result<([u8; 8], VerifyingKey), &'static str> {
    let trimmed = raw.trim();
    // Tauri 形式(公開鍵ファイル丸ごとを base64 化したもの)も展開する。
    let owned;
    let text = if !trimmed.contains('\n') && trimmed.len() > 80 {
        let decoded = decode_base64(trimmed)?;
        owned = String::from_utf8(decoded).map_err(|_| "invalid utf8 in pubkey")?;
        owned.trim()
    } else {
        trimmed
    };
    let b64_line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .ok_or("missing pubkey line")?;
    let bytes = decode_base64(b64_line)?;
    if bytes.len() != 42 {
        return Err("invalid pubkey length");
    }
    if &bytes[0..2] != b"Ed" {
        return Err("unsupported pubkey algorithm");
    }
    let key_id: [u8; 8] = bytes[2..10].try_into().map_err(|_| "bad key id")?;
    let pk_bytes: [u8; 32] = bytes[10..42].try_into().map_err(|_| "bad pk")?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid ed25519 pubkey")?;
    Ok((key_id, vk))
}

/// minisign 署名ファイルを検証し、成功時は `trusted comment:` の本文を返す。
/// Tauri signer が出す base64 ラップ済みの `.sig` にも対応する。
pub fn verify_minisig(
    pubkey_raw: &str,
    message: &[u8],
    sig_raw: &str,
) -> Result<String, &'static str> {
    let (pk_key_id, vk) = parse_pubkey(pubkey_raw)?;

    let trimmed = sig_raw.trim();
    let owned;
    let text = if !trimmed.contains("untrusted comment:") {
        let decoded = decode_base64(trimmed)?;
        owned = String::from_utf8(decoded).map_err(|_| "invalid utf8 in sig")?;
        owned.as_str()
    } else {
        trimmed
    };

    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    if lines.len() < 4 {
        return Err("minisign signature must have 4 lines");
    }
    if !lines[0].starts_with("untrusted comment:") {
        return Err("missing untrusted comment header");
    }
    let sig_box = decode_base64(lines[1])?;
    if sig_box.len() != 74 {
        return Err("invalid signature box length");
    }
    let sig_alg = &sig_box[0..2];
    let sig_key_id = &sig_box[2..10];
    if sig_key_id != pk_key_id {
        return Err("key id mismatch");
    }
    let sig_bytes: [u8; 64] = sig_box[10..74].try_into().map_err(|_| "bad sig bytes")?;
    let sig = Signature::from_bytes(&sig_bytes);

    match sig_alg {
        b"Ed" => {
            vk.verify_strict(message, &sig)
                .map_err(|_| "ed25519 signature verification failed")?;
        }
        b"ED" => {
            let hash = Blake2b512::digest(message);
            vk.verify_strict(&hash, &sig)
                .map_err(|_| "prehashed ed25519 signature verification failed")?;
        }
        _ => return Err("unsupported signature algorithm"),
    }

    let trusted_prefix = "trusted comment: ";
    let trusted_comment = lines[2]
        .strip_prefix(trusted_prefix)
        .ok_or("missing trusted comment line")?;
    let global_sig_vec = decode_base64(lines[3])?;
    let global_sig_bytes: [u8; 64] = global_sig_vec
        .try_into()
        .map_err(|_| "invalid global signature length")?;
    let global_sig = Signature::from_bytes(&global_sig_bytes);

    let mut global_msg = Vec::with_capacity(64 + trusted_comment.len());
    global_msg.extend_from_slice(&sig_bytes);
    global_msg.extend_from_slice(trusted_comment.as_bytes());
    vk.verify_strict(&global_msg, &global_sig)
        .map_err(|_| "global signature verification failed")?;

    Ok(trusted_comment.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn encode_base64(data: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        let mut i = 0;
        while i < data.len() {
            let b0 = data[i];
            let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
            let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < data.len() {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if i + 2 < data.len() {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            i += 3;
        }
        out
    }

    fn make_signed(
        sk: &SigningKey,
        key_id: [u8; 8],
        alg: &[u8; 2],
        msg: &[u8],
        trusted: &str,
    ) -> (String, String) {
        let mut pk_box = Vec::with_capacity(42);
        pk_box.extend_from_slice(b"Ed");
        pk_box.extend_from_slice(&key_id);
        pk_box.extend_from_slice(sk.verifying_key().as_bytes());
        let pub_b64 = encode_base64(&pk_box);

        let sig = if alg == b"ED" {
            let h = Blake2b512::digest(msg);
            sk.sign(&h)
        } else {
            sk.sign(msg)
        };
        let mut sig_box = Vec::with_capacity(74);
        sig_box.extend_from_slice(alg);
        sig_box.extend_from_slice(&key_id);
        sig_box.extend_from_slice(&sig.to_bytes());

        let mut global_msg = Vec::new();
        global_msg.extend_from_slice(&sig.to_bytes());
        global_msg.extend_from_slice(trusted.as_bytes());
        let global_sig = sk.sign(&global_msg);

        let sig_text = format!(
            "untrusted comment: test\n{}\ntrusted comment: {}\n{}\n",
            encode_base64(&sig_box),
            trusted,
            encode_base64(&global_sig.to_bytes()),
        );
        (pub_b64, sig_text)
    }

    #[test]
    fn default_pubkey_parses_with_expected_key_id() {
        let (key_id, _vk) = parse_pubkey(DEFAULT_MINISIGN_PUBKEY).expect("default pubkey");
        // minisign key ID is displayed in little-endian hex in comments: A1E8583DBE2B723F
        let displayed = u64::from_le_bytes(key_id);
        assert_eq!(format!("{displayed:016X}"), "A1E8583DBE2B723F");
    }

    #[test]
    fn active_pubkey_defaults_to_legacy_key_unless_injected() {
        let injected = option_env!("KAMELIO_NODE_MINISIGN_PUBKEY").unwrap_or("");
        if injected.is_empty() {
            assert_eq!(OFFICIAL_MINISIGN_PUBKEY, DEFAULT_MINISIGN_PUBKEY);
        } else {
            assert_eq!(OFFICIAL_MINISIGN_PUBKEY, injected);
        }
        parse_pubkey(OFFICIAL_MINISIGN_PUBKEY).expect("active pubkey parses");
    }

    #[test]
    fn verifies_both_prehashed_and_pure_minisig_and_rejects_tampering() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let key_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let msg = b"deadbeef  kamelio-node-v0.2.10-linux-x86_64.tar.gz\n";

        // 1. Prehashed (minisign -S, "ED")
        let (pub_b64, sig_ed_pre) = make_signed(&sk, key_id, b"ED", msg, "version:v0.2.10");
        assert_eq!(
            verify_minisig(&pub_b64, msg, &sig_ed_pre).unwrap(),
            "version:v0.2.10"
        );

        // 2. Pure Ed25519 (Tauri signer, "Ed") + base64-wrapped sig
        let (_, sig_ed_pure) = make_signed(&sk, key_id, b"Ed", msg, "version:v0.2.10");
        let wrapped = encode_base64(sig_ed_pure.as_bytes());
        assert_eq!(
            verify_minisig(&pub_b64, msg, &wrapped).unwrap(),
            "version:v0.2.10"
        );

        // 3. Tampered message fails
        assert!(verify_minisig(&pub_b64, b"tampered", &sig_ed_pre).is_err());

        // 4. Tampered trusted comment fails
        let bad_comment = sig_ed_pre.replace("version:v0.2.10", "version:v9.9.9");
        assert!(verify_minisig(&pub_b64, msg, &bad_comment).is_err());

        // 5. Wrong public key fails
        assert!(verify_minisig(DEFAULT_MINISIGN_PUBKEY, msg, &sig_ed_pre).is_err());
    }
}
