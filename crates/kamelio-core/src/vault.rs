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

/// パスワードとソルト・KDF パラメータから Argon2id で導出したマスター鍵。
///
/// Vault の書き込みは毎回ランダムな `write_salt` と HKDF で一意な暗号鍵を
/// 導出する(§12.4)ため、ロック解除中はこのマスター鍵を保持して再利用する
/// ことで、毎回の保存で Argon2id を再実行せずに済む。破棄時にゼロ化される。
#[derive(Clone)]
pub struct VaultKey {
    master: Zeroizing<[u8; 32]>,
    salt: [u8; SALT_LEN],
    params: Argon2idParams,
}

impl VaultKey {
    /// パスワードと新しいランダムソルトからマスター鍵を導出する(新規 Vault 作成時)。
    pub fn derive(password: &[u8], params: &Argon2idParams) -> CoreResult<Self> {
        let salt = password::generate_salt();
        Self::derive_with_salt(password, salt, params)
    }

    /// 既定の Argon2id パラメータでマスター鍵を導出する。
    pub fn derive_default(password: &[u8]) -> CoreResult<Self> {
        Self::derive(password, &Argon2idParams::default())
    }

    fn derive_with_salt(
        password: &[u8],
        salt: [u8; SALT_LEN],
        params: &Argon2idParams,
    ) -> CoreResult<Self> {
        let mut master = Zeroizing::new([0u8; 32]);
        password::derive_key(password, &salt, params, &mut master[..])?;
        Ok(Self {
            master,
            salt,
            params: *params,
        })
    }

    /// 指定したパスワードがこの `VaultKey` のマスター鍵と一致するか定数時間で検証する。
    pub fn verify_password(&self, password: &[u8]) -> CoreResult<bool> {
        let candidate = Self::derive_with_salt(password, self.salt, &self.params)?;
        let mut diff = 0u8;
        for (x, y) in self.master.iter().zip(candidate.master.iter()) {
            diff |= x ^ y;
        }
        Ok(diff == 0)
    }

    fn enc_key(&self, write_salt: &[u8; WRITE_SALT_LEN]) -> CoreResult<Zeroizing<[u8; 32]>> {
        Ok(derive_key32(
            None,
            &self.master[..],
            labels::KDF_VAULT_WRITE_KEY,
            write_salt,
        )?)
    }

    /// 端末側の鍵(非抽出 CryptoKey 等)でラップして保存するための鍵マテリアルを返す。
    ///
    /// 形式: version(1B = 1) || m_cost_kib(u32be) || t_cost(u32be) || p_cost(u32be)
    /// || salt(16B) || master(32B)。平文のマスター鍵を含むため、必ず呼び出し側で
    /// 暗号化してから永続化し、使用後はバッファをゼロ化すること。
    pub fn export_material(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(61));
        out.push(1);
        out.extend_from_slice(&self.params.m_cost_kib.to_be_bytes());
        out.extend_from_slice(&self.params.t_cost.to_be_bytes());
        out.extend_from_slice(&self.params.p_cost.to_be_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.master[..]);
        out
    }

    /// `export_material` で出力したバイト列から `VaultKey` を復元する。
    pub fn from_material(material: &[u8]) -> CoreResult<Self> {
        if material.len() != 61 || material[0] != 1 {
            return Err(CoreError::VaultFormat);
        }
        let be_u32 = |off: usize| {
            u32::from_be_bytes([material[off], material[off + 1], material[off + 2], material[off + 3]])
        };
        let params = Argon2idParams {
            m_cost_kib: be_u32(1),
            t_cost: be_u32(5),
            p_cost: be_u32(9),
        };
        if params.m_cost_kib < 1024
            || params.m_cost_kib > 2 * 1024 * 1024
            || params.t_cost < 1
            || params.t_cost > 32
            || params.p_cost < 1
            || params.p_cost > 16
        {
            return Err(CoreError::VaultFormat);
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&material[13..13 + SALT_LEN]);
        let mut master = Zeroizing::new([0u8; 32]);
        master.copy_from_slice(&material[29..61]);
        Ok(Self {
            master,
            salt,
            params,
        })
    }
}

struct ParsedVaultHeader<'a> {
    header_bytes: &'a [u8],
    ct: &'a [u8],
    salt: [u8; SALT_LEN],
    params: Argon2idParams,
    write_salt: [u8; WRITE_SALT_LEN],
    nonce: aead::Nonce,
}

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
        let key = VaultKey::derive(password, params)?;
        Self::seal_with_key(&key, plaintext)
    }

    /// 導出済みの `VaultKey` で平文を暗号化する。
    ///
    /// 書き込みごとに新しいランダム `write_salt` と `nonce` を生成して HKDF で
    /// 独立した暗号鍵を導出するため、同一 `VaultKey` の再利用でも §12.4 の
    /// 鍵一意性不変条件が保たれる。
    pub fn seal_with_key(key: &VaultKey, plaintext: &[u8]) -> CoreResult<Vec<u8>> {
        if plaintext.len() > MAX_PAYLOAD_LEN {
            return Err(CoreError::VaultFormat);
        }
        let write_salt: [u8; WRITE_SALT_LEN] = kamelio_crypto::rng::random_bytes();
        let nonce: aead::Nonce = kamelio_crypto::rng::random_bytes();

        let header = Value::map(vec![
            ("v", Value::Uint(FORMAT_VERSION)),
            ("suite", Value::Uint(SUITE_V1_ID as u64)),
            (
                "kdf",
                Value::map(vec![
                    ("algo", Value::text("argon2id")),
                    ("m", Value::Uint(key.params.m_cost_kib as u64)),
                    ("t", Value::Uint(key.params.t_cost as u64)),
                    ("p", Value::Uint(key.params.p_cost as u64)),
                    ("salt", Value::bytes(key.salt.to_vec())),
                ]),
            ),
            ("write_salt", Value::bytes(write_salt.to_vec())),
            ("nonce", Value::bytes(nonce.to_vec())),
        ]);
        let header_bytes = kamelio_cbor::encode(&header)?;

        let enc_key = key.enc_key(&write_salt)?;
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
        Self::open_with_key(password, data).map(|(pt, _)| pt)
    }

    /// Vault ファイルを復号し、以後の `seal_with_key` に再利用できる `VaultKey` も返す。
    pub fn open_with_key(
        password: &[u8],
        data: &[u8],
    ) -> CoreResult<(Zeroizing<Vec<u8>>, VaultKey)> {
        let parsed = Self::parse_header(data)?;
        let key = VaultKey::derive_with_salt(password, parsed.salt, &parsed.params)?;
        let pt = Self::decrypt_parsed(&key, &parsed)?;
        Ok((pt, key))
    }

    /// 復元済みの `VaultKey` で Vault ファイルを復号する(パスワード不要)。
    /// パスワードで開ける Vault ファイル形式そのものは変えない。
    /// ヘッダの KDF パラメータと salt が鍵と一致することも確かめ、不整合な鍵での
    /// 再シールによるパスワード復号不能を防ぐ。
    pub fn open_with_vault_key(key: &VaultKey, data: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
        let parsed = Self::parse_header(data)?;
        if parsed.salt != key.salt || parsed.params != key.params {
            return Err(CoreError::VaultAuth);
        }
        Self::decrypt_parsed(key, &parsed)
    }

    fn parse_header(data: &[u8]) -> CoreResult<ParsedVaultHeader<'_>> {
        if data.len() < 12 || &data[..8] != MAGIC {
            return Err(CoreError::VaultFormat);
        }
        let header_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        if header_len == 0 || header_len > 4096 || data.len() < 12 + header_len {
            return Err(CoreError::VaultFormat);
        }
        let header_bytes = &data[12..12 + header_len];
        let ct = &data[12 + header_len..];
        // Argon2id KDF や AEAD 復号の前に暗号文長の上下限を検査し、
        // 巨大な不正ファイルによるメモリ確保・CPU 消費を防ぐ。
        if ct.len() < aead::TAG_LEN || ct.len() > MAX_PAYLOAD_LEN + aead::TAG_LEN {
            return Err(CoreError::VaultFormat);
        }
        let header = kamelio_cbor::decode(header_bytes).map_err(|_| CoreError::VaultFormat)?;

        // フォーマットとスイートの検証(ダウングレード防止、§12.2)。
        if header.get_uint("v") != Some(FORMAT_VERSION) {
            return Err(CoreError::VaultFormat);
        }
        let suite = header.get_uint("suite").ok_or(CoreError::VaultFormat)?;
        let suite = u16::try_from(suite).map_err(|_| CoreError::SuiteMismatch)?;
        if CryptoSuite::from_id(suite) != Some(CryptoSuite::V1) {
            return Err(CoreError::SuiteMismatch);
        }

        let kdf = header.get("kdf").ok_or(CoreError::VaultFormat)?;
        if kdf.get_text("algo") != Some("argon2id") {
            return Err(CoreError::VaultFormat);
        }
        // u32 への暗黙切詰で上限検査をすり抜けないよう、範囲外は拒否する。
        let param = |k: &str| -> CoreResult<u32> {
            let x = kdf.get_uint(k).ok_or(CoreError::VaultFormat)?;
            u32::try_from(x).map_err(|_| CoreError::VaultFormat)
        };
        let params = Argon2idParams {
            m_cost_kib: param("m")?,
            t_cost: param("t")?,
            p_cost: param("p")?,
        };
        // 弱いパラメータへの書き換え(ダウングレード)を拒否する。
        if params.m_cost_kib < 1024 || params.t_cost < 1 || params.p_cost < 1 {
            return Err(CoreError::VaultFormat);
        }
        // 過大なパラメータも拒否する。上限がないと、Vault ファイルを
        // 改ざんできる攻撃者が m_cost を巨大値に書き換え、open 時の
        // Argon2 メモリ確保でプロセスを落とせる(可用性攻撃)。
        if params.m_cost_kib > 2 * 1024 * 1024
            || params.t_cost > 32
            || params.p_cost > 16
        {
            return Err(CoreError::VaultFormat);
        }
        let salt_bytes = kdf.get_bytes("salt").ok_or(CoreError::VaultFormat)?;
        if salt_bytes.len() != SALT_LEN {
            return Err(CoreError::VaultFormat);
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(salt_bytes);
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

        Ok(ParsedVaultHeader {
            header_bytes,
            ct,
            salt,
            params,
            write_salt,
            nonce,
        })
    }

    fn decrypt_parsed(
        key: &VaultKey,
        parsed: &ParsedVaultHeader<'_>,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        let enc_key = key.enc_key(&parsed.write_salt)?;
        let pt = Zeroizing::new(
            aead::decrypt(&enc_key, &parsed.nonce, parsed.header_bytes, parsed.ct)
                .map_err(|_| CoreError::VaultAuth)?,
        );
        if pt.len() > MAX_PAYLOAD_LEN {
            return Err(CoreError::VaultFormat);
        }
        Ok(pt)
    }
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
    fn excessive_kdf_params_rejected() {
        // m_cost を巨大値に書き換えた Vault は、認証以前にパラメータ
        // 検証で VaultFormat として拒否される(DoS 防止)。
        let data = Vault::seal_with_params(b"password", b"secret", &fast_params()).unwrap();
        let header_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let ct = &data[12 + header_len..];
        let header = kamelio_cbor::decode(&data[12..12 + header_len]).unwrap();
        // ヘッダの kdf.m を巨大値に差し替えて再シリアライズする。
        let entries = match &header {
            Value::Map(e) => e.clone(),
            _ => panic!("header is map"),
        };
        let mut rebuilt = Vec::new();
        for (k, v) in entries {
            if k == "kdf" {
                let mut kdf_entries = match v {
                    Value::Map(ke) => ke,
                    _ => panic!("kdf is map"),
                };
                kdf_entries.retain(|(kk, _)| kk != "m");
                kdf_entries.push(("m".to_string(), Value::Uint(u64::from(u32::MAX))));
                rebuilt.push((k, Value::Map(kdf_entries)));
            } else {
                rebuilt.push((k, v));
            }
        }
        let evil_header = kamelio_cbor::encode(&Value::Map(rebuilt)).unwrap();
        let mut evil = Vec::new();
        evil.extend_from_slice(MAGIC);
        evil.extend_from_slice(&(evil_header.len() as u32).to_be_bytes());
        evil.extend_from_slice(&evil_header);
        evil.extend_from_slice(ct);
        assert!(
            matches!(Vault::open(b"password", &evil), Err(CoreError::VaultFormat)),
            "oversized m_cost must be rejected before KDF execution"
        );
    }

    #[test]
    fn kdf_param_truncation_rejected() {
        // m = 2^32 + 1024 は u32 切詰で 1024(下限ちょうど)に化けていた。
        // 範囲外は切り詰めずに形式不正として拒否する。
        let data = Vault::seal_with_params(b"password", b"secret", &fast_params()).unwrap();
        let header_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let ct = &data[12 + header_len..];
        let header = kamelio_cbor::decode(&data[12..12 + header_len]).unwrap();
        let entries = match &header {
            Value::Map(e) => e.clone(),
            _ => panic!("header is map"),
        };
        let mut rebuilt = Vec::new();
        for (k, v) in entries {
            if k == "kdf" {
                let mut kdf_entries = match v {
                    Value::Map(ke) => ke,
                    _ => panic!("kdf is map"),
                };
                kdf_entries.retain(|(kk, _)| kk != "m");
                kdf_entries.push(("m".to_string(), Value::Uint((1u64 << 32) + 1024)));
                rebuilt.push((k, Value::map(kdf_entries)));
            } else {
                rebuilt.push((k, v));
            }
        }
        let evil_header = kamelio_cbor::encode(&Value::map(rebuilt)).unwrap();
        let mut evil = Vec::new();
        evil.extend_from_slice(MAGIC);
        evil.extend_from_slice(&(evil_header.len() as u32).to_be_bytes());
        evil.extend_from_slice(&evil_header);
        evil.extend_from_slice(ct);
        assert!(matches!(
            Vault::open(b"password", &evil),
            Err(CoreError::VaultFormat)
        ));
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

    #[test]
    fn truncated_ciphertext_rejected_before_kdf() {
        let data = Vault::seal_with_params(b"password", b"x", &fast_params()).unwrap();
        let header_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        // 暗号文が TAG_LEN 未満なら Argon2id 実行前に VaultFormat で拒否される。
        let truncated = &data[..12 + header_len + 4];
        assert!(matches!(
            Vault::open(b"password", truncated),
            Err(CoreError::VaultFormat)
        ));
    }

    #[test]
    fn seal_with_key_roundtrip_and_unique_ciphertext() {
        let key = VaultKey::derive(b"password", &fast_params()).unwrap();
        let a = Vault::seal_with_key(&key, b"payload-1").unwrap();
        let b = Vault::seal_with_key(&key, b"payload-1").unwrap();
        // 同じ VaultKey でも write_salt と nonce が毎回異なり暗号文は一意。
        assert_ne!(a, b);
        let (pt, opened_key) = Vault::open_with_key(b"password", &a).unwrap();
        assert_eq!(&pt[..], b"payload-1");
        // open_with_key で得た鍵で再シールしても通常の Vault::open で復号できる。
        let c = Vault::seal_with_key(&opened_key, b"payload-2").unwrap();
        assert_eq!(&Vault::open(b"password", &c).unwrap()[..], b"payload-2");
        assert!(matches!(
            Vault::open(b"wrong", &c),
            Err(CoreError::VaultAuth)
        ));
    }

    #[test]
    fn vault_key_material_roundtrip_and_open_without_password() {
        let key = VaultKey::derive(b"password", &fast_params()).unwrap();
        let data = Vault::seal_with_key(&key, b"wrapped-payload").unwrap();
        let material = key.export_material();
        assert_eq!(material.len(), 61);
        let restored = VaultKey::from_material(&material).unwrap();
        let pt = Vault::open_with_vault_key(&restored, &data).unwrap();
        assert_eq!(&pt[..], b"wrapped-payload");
        assert!(restored.verify_password(b"password").unwrap());
        assert!(!restored.verify_password(b"wrong-pass").unwrap());
        // 復元した鍵でシールし直しても、元のパスワードで開ける。
        let resealed = Vault::seal_with_key(&restored, b"second").unwrap();
        assert_eq!(&Vault::open(b"password", &resealed).unwrap()[..], b"second");
        // 壊れたマテリアルや別の鍵では開けない。
        assert!(VaultKey::from_material(&material[..60]).is_err());
        let mut bad_ver = material.to_vec();
        bad_ver[0] = 2;
        assert!(VaultKey::from_material(&bad_ver).is_err());
        let mut bad_salt = material.to_vec();
        bad_salt[13] ^= 0xff;
        let mismatched = VaultKey::from_material(&bad_salt).unwrap();
        assert!(matches!(
            Vault::open_with_vault_key(&mismatched, &data),
            Err(CoreError::VaultAuth)
        ));
        let mut bad_params = material.to_vec();
        bad_params[1..5].copy_from_slice(&2048u32.to_be_bytes());
        let mismatched_params = VaultKey::from_material(&bad_params).unwrap();
        assert!(matches!(
            Vault::open_with_vault_key(&mismatched_params, &data),
            Err(CoreError::VaultAuth)
        ));
        let other = VaultKey::derive(b"other-pass", &fast_params()).unwrap();
        assert!(Vault::open_with_vault_key(&other, &data).is_err());
    }
}
