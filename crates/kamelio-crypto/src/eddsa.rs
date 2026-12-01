//! Ed25519 古典署名(概要書 §12.1)。
//!
//! アカウントルート鍵・端末署名鍵・プレキー署名に使う。
//! 量子耐性のため ML-DSA とのハイブリッド署名(§14.5)は kamelio-core 側で
//! 合成する。ここでは Ed25519 単独のプリミティブだけを提供する。

use crate::{CryptoError, CryptoResult};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// 公開鍵長(バイト)。
pub const PUBLIC_KEY_LEN: usize = 32;
/// 秘密鍵シード長(バイト)。
pub const SECRET_KEY_LEN: usize = 32;
/// 署名長(バイト)。
pub const SIGNATURE_LEN: usize = 64;

/// Ed25519 署名鍵。Drop 時に内部がゼロ化される。
pub struct Ed25519SigningKey(SigningKey);

impl Ed25519SigningKey {
    pub fn generate() -> Self {
        let seed = zeroize::Zeroizing::new(crate::rng::random_bytes());
        Ed25519SigningKey(SigningKey::from_bytes(&seed))
    }

    /// 32 バイトのシードから復元する。
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_LEN]) -> Self {
        Ed25519SigningKey(SigningKey::from_bytes(bytes))
    }

    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; SECRET_KEY_LEN]> {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }

    pub fn verifying_key(&self) -> Ed25519VerifyingKey {
        Ed25519VerifyingKey(self.0.verifying_key())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.0.sign(message).to_bytes()
    }
}

/// Ed25519 検証鍵。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed25519VerifyingKey(VerifyingKey);

impl Ed25519VerifyingKey {
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> CryptoResult<Self> {
        let vk = VerifyingKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
        if vk.is_weak() {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(Ed25519VerifyingKey(vk))
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    /// 厳格検証(`verify_strict`)で小位数点・非正規エンコードを拒否する。
    pub fn verify(&self, message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> CryptoResult<()> {
        let sig = Signature::from_bytes(signature);
        self.0
            .verify_strict(message, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let sk = Ed25519SigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign(b"kamelio");
        vk.verify(b"kamelio", &sig).unwrap();
    }

    #[test]
    fn wrong_message_rejected() {
        let sk = Ed25519SigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign(b"kamelio");
        assert_eq!(
            vk.verify(b"other", &sig),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn wrong_key_rejected() {
        let sk1 = Ed25519SigningKey::generate();
        let sk2 = Ed25519SigningKey::generate();
        let sig = sk1.sign(b"kamelio");
        assert_eq!(
            sk2.verifying_key().verify(b"kamelio", &sig),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn serialization_roundtrip() {
        let sk = Ed25519SigningKey::generate();
        let restored = Ed25519SigningKey::from_bytes(&sk.to_bytes());
        assert_eq!(
            sk.verifying_key().to_bytes(),
            restored.verifying_key().to_bytes()
        );
    }
}
