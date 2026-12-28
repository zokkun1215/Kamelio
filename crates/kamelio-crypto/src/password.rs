//! Argon2id パスワード KDF(RFC 9106、概要書 §12.1 / §24.4)。
//!
//! バックアップパスワードや Vault パスワードから鍵を導出する。
//! リカバリーフレーズ(§13.6)とは別物であり、人間が決めたパスワードを
//! ルート鍵に使う設計にはしない。

use crate::{CryptoError, CryptoResult};
use argon2::{Algorithm, Argon2, Params, Version};

/// Argon2id のデフォルトパラメータ。
///
/// 概要書はパラメータを未定としているため、RFC 9106 の推奨(m=64 MiB, t=3, p=4 は
/// マルチコア前提)を参考に、モバイル端末でも現実的な次の値を初期値とする。
/// m=64 MiB, t=3, p=1。パラメータはバックアップフォーマットに保存し(§24.4)、
/// 将来の変更に対応する(鍵導出のバージョン管理)。
pub const DEFAULT_M_COST_KIB: u32 = 64 * 1024;
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 1;

/// ソルト長(バイト)。
pub const SALT_LEN: usize = 16;

/// Argon2id パラメータ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2idParams {
    /// メモリ(KiB)。
    pub m_cost_kib: u32,
    /// 反復回数。
    pub t_cost: u32,
    /// 並列度。
    pub p_cost: u32,
}

impl Default for Argon2idParams {
    fn default() -> Self {
        Argon2idParams {
            m_cost_kib: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        }
    }
}

impl Argon2idParams {
    fn to_params(self) -> CryptoResult<Params> {
        // 未信頼の保存パラメータ由来でも KDF 実行前に異常値を拒否する
        // (Vault 側の検証と二重に上限を掛ける)。
        if !(1024..=2 * 1024 * 1024).contains(&self.m_cost_kib)
            || !(1..=32).contains(&self.t_cost)
            || !(1..=16).contains(&self.p_cost)
        {
            return Err(CryptoError::PasswordKdf);
        }
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, None)
            .map_err(|_| CryptoError::PasswordKdf)
    }
}

/// Argon2id でパスワードから鍵を導出する。
///
/// `salt` はランダム生成し、暗号文とともに保存すること(§24.4)。
/// 出力長は `out_len` バイト(32 バイト以上を推奨)。
pub fn derive_key(
    password: &[u8],
    salt: &[u8],
    params: &Argon2idParams,
    out: &mut [u8],
) -> CryptoResult<()> {
    if out.len() < 16 {
        return Err(CryptoError::InvalidLength);
    }
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.to_params()?);
    argon
        .hash_password_into(password, salt, out)
        .map_err(|_| CryptoError::PasswordKdf)
}

/// 新しいランダムソルトを生成する。
pub fn generate_salt() -> [u8; SALT_LEN] {
    crate::rng::random_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    // テストではメモリを小さくして高速化する。
    fn test_params() -> Argon2idParams {
        Argon2idParams {
            m_cost_kib: 1024,
            t_cost: 2,
            p_cost: 1,
        }
    }

    #[test]
    fn deterministic_for_same_input() {
        let salt = [7u8; SALT_LEN];
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        derive_key(b"password", &salt, &test_params(), &mut a).unwrap();
        derive_key(b"password", &salt, &test_params(), &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn salt_changes_output() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        derive_key(b"password", &[1u8; SALT_LEN], &test_params(), &mut a).unwrap();
        derive_key(b"password", &[2u8; SALT_LEN], &test_params(), &mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn password_changes_output() {
        let salt = [7u8; SALT_LEN];
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        derive_key(b"password1", &salt, &test_params(), &mut a).unwrap();
        derive_key(b"password2", &salt, &test_params(), &mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn too_short_output_rejected() {
        let mut out = [0u8; 8];
        assert_eq!(
            derive_key(b"pw", &[0u8; SALT_LEN], &test_params(), &mut out),
            Err(CryptoError::InvalidLength)
        );
    }
}
