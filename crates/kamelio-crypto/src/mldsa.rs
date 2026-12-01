//! ML-DSA-65 耐量子署名(FIPS 204、概要書 §12.1)。
//!
//! パラメータセットは概要書では未確定(§30)だが、セキュリティと性能の均衡から
//! ML-DSA-65(NIST セキュリティカテゴリ 3)を採用候補とする。
//! 署名はランダム化署名(hedged)を使い、コンテキスト文字列には署名対象の
//! 種類ラベル(§12.6)を入れてドメイン分離する。

use crate::{CryptoError, CryptoResult};
use ml_dsa::{MlDsa65, Seed, Signature, SigningKey, VerifyingKey};
use zeroize::{Zeroize, Zeroizing};

/// ML-DSA-65 検証鍵のエンコード長(バイト)。
pub const VK_LEN: usize = 1952;
/// ML-DSA-65 署名長(バイト)。
pub const SIG_LEN: usize = 3309;
/// 署名鍵シード長(バイト)。
pub const SEED_LEN: usize = 32;
/// コンテキスト文字列の最大長(FIPS 204)。
pub const MAX_CTX_LEN: usize = 255;

/// ML-DSA-65 署名鍵。
pub struct MlDsaSigningKey(SigningKey<MlDsa65>);

impl MlDsaSigningKey {
    /// CSPRNG から新規生成する。
    pub fn generate() -> Self {
        let seed_bytes = Zeroizing::new(crate::rng::random_bytes::<SEED_LEN>());
        let mut seed = Seed::try_from(&seed_bytes[..]).expect("seed length fixed");
        let sk = SigningKey::from_seed(&seed);
        seed.zeroize();
        MlDsaSigningKey(sk)
    }

    /// 32 バイトのシードから復元する。
    pub fn from_seed_bytes(seed: &[u8; SEED_LEN]) -> Self {
        let mut seed_arr = Seed::try_from(&seed[..]).expect("seed length fixed");
        let sk = SigningKey::from_seed(&seed_arr);
        seed_arr.zeroize();
        MlDsaSigningKey(sk)
    }

    /// シードとしてエクスポートする(ゼロ化つき)。
    pub fn to_seed_bytes(&self) -> Zeroizing<[u8; SEED_LEN]> {
        let mut seed = self.0.to_seed();
        let mut out = Zeroizing::new([0u8; SEED_LEN]);
        out.copy_from_slice(seed.as_slice());
        seed.zeroize();
        out
    }

    pub fn verifying_key(&self) -> MlDsaVerifyingKey {
        MlDsaVerifyingKey(self.0.expanded_key().verifying_key())
    }

    /// ランダム化署名(hedged)で署名する。
    ///
    /// `ctx` は 255 バイトまで。署名対象の種類ラベル(§12.6)を入れることで
    /// 型の異なる署名オブジェクト間での署名流用を暗号学的に防ぐ。
    pub fn sign(&self, message: &[u8], ctx: &[u8]) -> CryptoResult<Vec<u8>> {
        if ctx.len() > MAX_CTX_LEN {
            return Err(CryptoError::InvalidLength);
        }
        let sig = self
            .0
            .expanded_key()
            .sign_randomized(message, ctx, &mut crate::rng::sys_rng())
            .map_err(|_| CryptoError::Sign)?;
        Ok(sig.encode().as_slice().to_vec())
    }
}

/// ML-DSA-65 検証鍵。
#[derive(Clone)]
pub struct MlDsaVerifyingKey(VerifyingKey<MlDsa65>);

impl MlDsaVerifyingKey {
    pub fn from_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != VK_LEN {
            return Err(CryptoError::InvalidLength);
        }
        type Encoded = ml_dsa::EncodedVerifyingKey<MlDsa65>;
        let arr: &Encoded = bytes.try_into().map_err(|_| CryptoError::InvalidLength)?;
        Ok(MlDsaVerifyingKey(VerifyingKey::decode(arr)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.encode().as_slice().to_vec()
    }

    /// 署名を検証する。`ctx` は署名時と同じものを指定する。
    pub fn verify(&self, message: &[u8], ctx: &[u8], signature: &[u8]) -> CryptoResult<()> {
        if ctx.len() > MAX_CTX_LEN {
            return Err(CryptoError::InvalidLength);
        }
        if signature.len() != SIG_LEN {
            return Err(CryptoError::InvalidSignatureEncoding);
        }
        type Encoded = ml_dsa::EncodedSignature<MlDsa65>;
        let arr: &Encoded = signature
            .try_into()
            .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
        let sig = Signature::<MlDsa65>::decode(arr).ok_or(CryptoError::InvalidSignatureEncoding)?;
        if self.0.verify_with_context(message, ctx, &sig) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let sk = MlDsaSigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign(b"kamelio", b"kamelio-profile-v1").unwrap();
        assert_eq!(sig.len(), SIG_LEN);
        vk.verify(b"kamelio", b"kamelio-profile-v1", &sig).unwrap();
    }

    #[test]
    fn wrong_context_rejected() {
        // 種類ラベルが違えば同じ署名者・同じメッセージでも検証失敗する。
        let sk = MlDsaSigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign(b"data", b"kamelio-profile-v1").unwrap();
        assert_eq!(
            vk.verify(b"data", b"kamelio-device-list-v1", &sig),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn wrong_message_rejected() {
        let sk = MlDsaSigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign(b"data", b"ctx").unwrap();
        assert_eq!(
            vk.verify(b"other", b"ctx", &sig),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn vk_serialization_roundtrip() {
        let sk = MlDsaSigningKey::generate();
        let vk = sk.verifying_key();
        assert_eq!(vk.to_bytes().len(), VK_LEN);
        let restored = MlDsaVerifyingKey::from_bytes(&vk.to_bytes()).unwrap();
        assert_eq!(vk.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn seed_roundtrip() {
        let sk = MlDsaSigningKey::generate();
        let seed = sk.to_seed_bytes();
        let restored = MlDsaSigningKey::from_seed_bytes(&seed);
        assert_eq!(
            sk.verifying_key().to_bytes(),
            restored.verifying_key().to_bytes()
        );
    }

    #[test]
    fn malformed_signature_encoding_rejected() {
        let sk = MlDsaSigningKey::generate();
        let vk = sk.verifying_key();
        assert_eq!(
            vk.verify(b"m", b"ctx", &[0u8; 100]),
            Err(CryptoError::InvalidSignatureEncoding)
        );
    }
}
