//! Vault — パスワードで保護された暗号化ストレージ(概要書 §24.4 相当)。
//!
//! フォーマット v1:
//! ```text
//! magic "KMLVLT01" (8 bytes)
//! header_len u32be
//! header_cbor  — v, suite, kdf {m,t,p,salt}, write_salt(16B), nonce(12B)
//! ciphertext   — Camellia-256/GCM(enc_key, nonce, aad=header_cbor, plaintext)
//! ```
//!
//! ## ノンス管理(§12.4 準拠)
//!
//! パスワード由来のマスター鍵は書き込み間で変わらないため、同一鍵での
//! ノンス再利用を防ぐ必要がある。そこで書き込みごとにランダムな
//! `write_salt` を生成し、HKDF で**書き込みごとに独立した暗号鍵**を導出する。
//! 鍵が書き込みごとに一意なので、ノンス(乱数)の衝突は問題にならない。
//! 「乱数だけでノンスの一意性を保証したとはみなさない」(§12.4)という
//! 原則に対し、鍵の一意性で担保する設計である。

use crate::error::{CoreError, CoreResult};
use crate::labels;
use crate::suite::{CryptoSuite, SUITE_V1_ID};
use kamelio_cbor::Value;
use kamelio_crypto::aead;
use kamelio_crypto::hkdf::derive_key32;
use kamelio_crypto::password::{
    self, Argon2idParams, SALT_LEN,
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"KMLVLT01";
const WRITE_SALT_LEN: usize = 16;
const FORMAT_VERSION: u64 = 1;

/// 平文ペイロードの最大サイズ(16 MiB)。
/// 過大な入力によるメモリ枯渇を防ぐ。Vault に入れるのは鍵・設定であり、
/// メディア本体は別の仕組み(§21)で扱う。
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Vault のシール(暗号化)とオープン(復号)。
pub struct Vault;

impl Vault {
    /// 平文をパスワードで暗号化し、Vault ファイルのバイト列を返す。
    pub fn seal(password: &[u8], plaintext: &[u8]) -> CoreResult<Vec<u8>> {
        Self::seal_with_params(password, plaintext, &Argon2idParams::default())
    }

    /// KDF パラメータを指定してシールする。
    pub fn seal_with_params(
        password: &[u8],
        plaintext: &[u8],
        params: &Argon2idParams,
    ) -> CoreResult<Vec<u8>> {
        if plaintext.len() > MAX_PAYLOAD_LEN {
            return Err(CoreError::VaultFormat);
        }
        let salt = password::generate_salt();
        let write_salt: [u8; WRITE_SALT_LEN] = kamelio_crypto::rng::random_bytes();
        let nonce: aead::Nonce = kamelio_crypto::rng::random_bytes();

        let header = Value::map(vec![
            ("v", Value::Uint(FORMAT_VERSION)),
            ("suite", Value::Uint(SUITE_V1_ID as u64)),
            (
                "kdf",
                Value::map(vec![
                    ("algo", Value::text("argon2id")),
                    ("m", Value::Uint(params.m_cost_kib as u64)),
                    ("t", Value::Uint(params.t_cost as u64)),
                    ("p", Value::Uint(params.p_cost as u64)),
                    ("salt", Value::bytes(salt.to_vec())),
                ]),
            ),
            ("write_salt", Value::bytes(write_salt.to_vec())),
            ("nonce", Value::bytes(nonce.to_vec())),
        ]);
        let header_bytes = kamelio_cbor::encode(&header)?;

        let enc_key = derive_enc_key(password, &salt, params, &write_salt)?;
        let ct = aead::encrypt(&enc_key, &nonce, &header_bytes, plaintext)?;

        let mut out = Vec::with_capacity(8 + 4 + header_bytes.len() + ct.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Vault ファイルを復号する。
    ///
    /// パスワード誤り・改ざんはいずれも `CoreError::VaultAuth` で、
    /// 攻撃者に区別を教えない。
    pub fn open(password: &[u8], data: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
        if data.len() < 12 || &data[..8] != MAGIC {
            return Err(CoreError::VaultFormat);
        }
        let header_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        if header_len == 0 || header_len > 4096 || data.len() < 12 + header_len {
            return Err(CoreError::VaultFormat);
        }
        let header_bytes = &data[12..12 + header_len];
        let ct = &data[12 + header_len..];
        let header = kamelio_cbor::decode(header_bytes).map_err(|_| CoreError::VaultFormat)?;

        // フォーマットとスイートの検証(ダウングレード防止、§12.2)。
        if header.get_uint("v") != Some(FORMAT_VERSION) {
            return Err(CoreError::VaultFormat);
        }
        let suite = header.get_uint("suite").ok_or(CoreError::VaultFormat)?;
        if CryptoSuite::from_id(suite as u16) != Some(CryptoSuite::V1) {
            return Err(CoreError::SuiteMismatch);
        }

        let kdf = header.get("kdf").ok_or(CoreError::VaultFormat)?;
        if kdf.get_text("algo") != Some("argon2id") {
            return Err(CoreError::VaultFormat);
        }
        let params = Argon2idParams {
            m_cost_kib: kdf.get_uint("m").ok_or(CoreError::VaultFormat)? as u32,
            t_cost: kdf.get_uint("t").ok_or(CoreError::VaultFormat)? as u32,
            p_cost: kdf.get_uint("p").ok_or(CoreError::VaultFormat)? as u32,
        };
        // 弱いパラメータへの書き換え(ダウングレード)を拒否する。
        if params.m_cost_kib < 1024 || params.t_cost < 1 || params.p_cost < 1 {
            return Err(CoreError::VaultFormat);
        }
        let salt = kdf.get_bytes("salt").ok_or(CoreError::VaultFormat)?;
        if salt.len() != SALT_LEN {
            return Err(CoreError::VaultFormat);
        }
        let write_salt_bytes = header
            .get_bytes("write_salt")
            .ok_or(CoreError::VaultFormat)?;
        if write_salt_bytes.len() != WRITE_SALT_LEN {
            return Err(CoreError::VaultFormat);
        }
        let mut write_salt = [0u8; WRITE_SALT_LEN];
        write_salt.copy_from_slice(write_salt_bytes);
        let nonce_bytes = header.get_bytes("nonce").ok_or(CoreError::VaultFormat)?;
        if nonce_bytes.len() != aead::NONCE_LEN {
            return Err(CoreError::VaultFormat);
        }
        let mut nonce = [0u8; aead::NONCE_LEN];
        nonce.copy_from_slice(nonce_bytes);

        let enc_key = derive_enc_key(password, salt, &params, &write_salt)?;
        let pt = aead::decrypt(&enc_key, &nonce, header_bytes, ct)
            .map_err(|_| CoreError::VaultAuth)?;
        if pt.len() > MAX_PAYLOAD_LEN {
            return Err(CoreError::VaultFormat);
        }
        Ok(Zeroizing::new(pt))
    }
}

/// パスワード → マスター鍵(Argon2id)→ 書き込みごとの暗号鍵(HKDF)。
fn derive_enc_key(
    password: &[u8],
    salt: &[u8],
    params: &Argon2idParams,
    write_salt: &[u8; WRITE_SALT_LEN],
) -> CoreResult<Zeroizing<[u8; 32]>> {
    let mut master = Zeroizing::new([0u8; 32]);
    password::derive_key(password, salt, params, &mut master[..])?;
    Ok(derive_key32(
        None,
        &master[..],
        labels::KDF_VAULT_WRITE_KEY,
        write_salt,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_params() -> Argon2idParams {
        // テストではメモリを小さくする(本番パラメータは DEFAULT)。
        Argon2idParams {
            m_cost_kib: 1024,
            t_cost: 2,
            p_cost: 1,
        }
    }

    #[test]
    fn seal_open_roundtrip() {
        let data = Vault::seal_with_params(b"password", b"secret payload", &fast_params()).unwrap();
        let pt = Vault::open(b"password", &data).unwrap();
        assert_eq!(&pt[..], b"secret payload");
    }

    #[test]
    fn wrong_password_rejected() {
        let data = Vault::seal_with_params(b"password", b"secret", &fast_params()).unwrap();
        assert!(matches!(
            Vault::open(b"wrong", &data),
            Err(CoreError::VaultAuth)
        ));
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let mut data = Vault::seal_with_params(b"password", b"secret", &fast_params()).unwrap();
        let last = data.len() - 1;
        data[last] ^= 1;
        assert!(matches!(
            Vault::open(b"password", &data),
            Err(CoreError::VaultAuth)
        ));
    }

    #[test]
    fn tampered_header_rejected() {
        // ヘッダーは AAD なので、改ざんすると認証に失敗する。
        let mut data = Vault::seal_with_params(b"password", b"secret", &fast_params()).unwrap();
        // KDF パラメータの辺り(ヘッダー内)を反転。
        data[20] ^= 1;
        assert!(Vault::open(b"password", &data).is_err());
    }

    #[test]
    fn bad_magic_rejected() {
        let mut data = Vault::seal_with_params(b"password", b"x", &fast_params()).unwrap();
        data[0] = b'X';
        assert!(matches!(
            Vault::open(b"password", &data),
            Err(CoreError::VaultFormat)
        ));
    }

    #[test]
    fn each_write_uses_unique_key() {
        // 同じパスワード・同じ平文でも write_salt が違うため暗号文は毎回異なる。
        let a = Vault::seal_with_params(b"password", b"same", &fast_params()).unwrap();
        let b = Vault::seal_with_params(b"password", b"same", &fast_params()).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn default_params_accepted() {
        // 本番パラメータでも開けることだけ確認(重いので1回だけ)。
        let data = Vault::seal(b"password", b"x").unwrap();
        assert_eq!(&Vault::open(b"password", &data).unwrap()[..], b"x");
    }
}
