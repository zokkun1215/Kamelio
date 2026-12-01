//! X25519 古典鍵交換(概要書 §12.1)。
//!
//! 秘密のライフタイムで 3 種に分ける。
//! - `X25519StaticSecret`: 端末の鍵交換鍵 IKX(§13.4)など長期鍵。
//! - `X25519ReusableSecret`: ラチェットの DH 鍵(複数回 DH するが更新される)。
//! - 一時鍵は EphemeralSecret 相当として、生成してすぐ使い捨てる用途のみ。

use crate::{CryptoError, CryptoResult};
use x25519_dalek::{PublicKey, StaticSecret};

/// X25519 公開鍵(32 バイト)。
///
/// Montgomery 曲線の u 座標は任意の 32 バイトがエンコードとして成立するため、
/// デコードは失敗しない。小位数点による攻撃は DH 時の contributory 検査で防ぐ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X25519PublicKey(PublicKey);

impl X25519PublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        X25519PublicKey(PublicKey::from(bytes))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub(crate) fn inner(&self) -> &PublicKey {
        &self.0
    }
}

/// 長期の X25519 秘密鍵。Drop 時にゼロ化される(x25519-dalek の zeroize 対応)。
pub struct X25519StaticSecret(StaticSecret);

impl X25519StaticSecret {
    pub fn generate() -> Self {
        X25519StaticSecret(StaticSecret::random_from_rng(&mut crate::rng::csprng()))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        X25519StaticSecret(StaticSecret::from(bytes))
    }

    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }

    pub fn public_key(&self) -> X25519PublicKey {
        X25519PublicKey(PublicKey::from(&self.0))
    }

    /// 共有秘密を計算する。非 contributory(全ゼロ)の共有秘密は拒否する。
    pub fn diffie_hellman(
        &self,
        their_public: &X25519PublicKey,
    ) -> CryptoResult<zeroize::Zeroizing<[u8; 32]>> {
        let shared = self.0.diffie_hellman(their_public.inner());
        if !shared.was_contributory() {
            return Err(CryptoError::NonContributorySecret);
        }
        // 共有秘密は平文配列で返さない(呼び出し側の破棄時にゼロ化)。
        Ok(zeroize::Zeroizing::new(shared.to_bytes()))
    }
}

/// ラチェット用の再利用可能な X25519 秘密鍵。
///
/// DH ラチェットでは、自分の現在の DH 鍵と相手の新しい公開鍵で繰り返し
/// DH を行う。x25519-dalek v3 の ReusableSecret はシリアライズを持たないため、
/// セッション状態の永続化(§15.7)に必要なバイト列変換を備えた StaticSecret を
/// 内部表現に使う。型を分けているのは、長期鍵とラチェット鍵の混用を防ぐため。
pub struct X25519ReusableSecret(StaticSecret);

impl X25519ReusableSecret {
    /// 秘密鍵を複製する(内部表現のクローン。平文配列の一時コピーを作らない)。
    pub fn duplicate(&self) -> Self {
        X25519ReusableSecret(self.0.clone())
    }

    /// 静的鍵と同じ素材の再利用鍵を作る(SPK を初期ラチェット鍵にする用途)。
    pub fn from_static(secret: &X25519StaticSecret) -> Self {
        X25519ReusableSecret(secret.0.clone())
    }

    pub fn generate() -> Self {
        X25519ReusableSecret(StaticSecret::random_from_rng(&mut crate::rng::csprng()))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        X25519ReusableSecret(StaticSecret::from(bytes))
    }

    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }

    pub fn public_key(&self) -> X25519PublicKey {
        X25519PublicKey(PublicKey::from(&self.0))
    }

    pub fn diffie_hellman(
        &self,
        their_public: &X25519PublicKey,
    ) -> CryptoResult<zeroize::Zeroizing<[u8; 32]>> {
        let shared = self.0.diffie_hellman(their_public.inner());
        if !shared.was_contributory() {
            return Err(CryptoError::NonContributorySecret);
        }
        // 共有秘密は平文配列で返さない(呼び出し側の破棄時にゼロ化)。
        Ok(zeroize::Zeroizing::new(shared.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dh_agrees() {
        let a = X25519StaticSecret::generate();
        let b = X25519StaticSecret::generate();
        let sa = a.diffie_hellman(&b.public_key()).unwrap();
        let sb = b.diffie_hellman(&a.public_key()).unwrap();
        assert_eq!(sa, sb);
    }

    #[test]
    fn reusable_secret_agrees() {
        let a = X25519ReusableSecret::generate();
        let b = X25519ReusableSecret::generate();
        let sa = a.diffie_hellman(&b.public_key()).unwrap();
        let sb = b.diffie_hellman(&a.public_key()).unwrap();
        assert_eq!(sa, sb);
    }

    #[test]
    fn all_zero_public_key_rejected() {
        // 小位数点攻撃: 全ゼロの u 座標は非 contributory な共有秘密を生む。
        let a = X25519StaticSecret::generate();
        let evil = X25519PublicKey::from_bytes([0u8; 32]);
        assert_eq!(
            a.diffie_hellman(&evil),
            Err(CryptoError::NonContributorySecret)
        );
    }

    #[test]
    fn serialization_roundtrip() {
        let a = X25519StaticSecret::generate();
        let bytes = a.to_bytes();
        let b = X25519StaticSecret::from_bytes(*bytes);
        assert_eq!(a.public_key().to_bytes(), b.public_key().to_bytes());
    }
}
