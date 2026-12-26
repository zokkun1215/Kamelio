//! Ed25519 + ML-DSA-65 のハイブリッド署名(概要書 §14.5)。
//!
//! Ed25519 単独では将来の量子計算機に対する署名耐性がないため、
//! ルート鍵・端末鍵の署名は両方式の合成とし、**両方の検証が成功した場合のみ**
//! 受理する(AND モード)。片方が破られてももう片方が安全性を維持する。
//!
//! 署名入力は `label || 0x00 || body`(§12.6 の種類ラベル前置)。
//! ML-DSA 側はコンテキスト文字列にも label を入れて二重にドメイン分離する。

use crate::error::{CoreError, CoreResult};
use kamelio_crypto::eddsa::{Ed25519SigningKey, Ed25519VerifyingKey};
use kamelio_crypto::mldsa::{MlDsaSigningKey, MlDsaVerifyingKey};
use kamelio_crypto::CryptoError;
use zeroize::Zeroizing;

/// ハイブリッド検証鍵のエンコード長(Ed25519 32 + ML-DSA-65 1952)。
pub const HYBRID_VK_LEN: usize = 32 + 1952;
/// ハイブリッド署名のエンコード長(Ed25519 64 + ML-DSA-65 3309)。
pub const HYBRID_SIG_LEN: usize = 64 + 3309;
/// 各方式のシード長(それぞれ 32 バイト)。
pub const SEED_LEN: usize = 32;

/// ハイブリッド署名鍵。
pub struct HybridSigningKey {
    ed: Ed25519SigningKey,
    pq: MlDsaSigningKey,
}

impl HybridSigningKey {
    /// CSPRNG から新規生成する。
    pub fn generate() -> Self {
        HybridSigningKey {
            ed: Ed25519SigningKey::generate(),
            pq: MlDsaSigningKey::generate(),
        }
    }

    /// シードから復元する(リカバリーフレーズからの導出用)。
    pub fn from_seeds(ed_seed: &[u8; SEED_LEN], pq_seed: &[u8; SEED_LEN]) -> Self {
        HybridSigningKey {
            ed: Ed25519SigningKey::from_bytes(ed_seed),
            pq: MlDsaSigningKey::from_seed_bytes(pq_seed),
        }
    }

    /// Ed25519 シードを返す(ゼロ化つき)。
    pub fn ed_seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        self.ed.to_bytes()
    }

    /// ML-DSA シードを返す(ゼロ化つき)。
    pub fn pq_seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        self.pq.to_seed_bytes()
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            ed: self.ed.verifying_key(),
            pq: self.pq.verifying_key(),
        }
    }

    /// `label || 0x00 || body` に署名する。
    pub fn sign(&self, label: &str, body: &[u8]) -> CoreResult<HybridSignature> {
        let input = signed_input(label, body);
        let ed_sig = self.ed.sign(&input[..]);
        let pq_sig = self.pq.sign(&input[..], label.as_bytes())?;
        Ok(HybridSignature { ed: ed_sig, pq: pq_sig })
    }
}

/// 署名入力の構成。ラベルとボディの境界を 0x00 で区切る。
/// (ラベルは ASCII 識別子で 0x00 を含まないため、連結のあいまいさがない)
///
/// ボディにはグループ配布のシードなど秘密値が含まれるため、破棄時にゼロ化する。
pub(crate) fn signed_input(label: &str, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(label.len() + 1 + body.len()));
    v.extend_from_slice(label.as_bytes());
    v.push(0);
    v.extend_from_slice(body);
    v
}

/// ハイブリッド検証鍵。
#[derive(Clone)]
pub struct HybridVerifyingKey {
    ed: Ed25519VerifyingKey,
    pq: MlDsaVerifyingKey,
}

impl HybridVerifyingKey {
    /// 固定長エンコード: ed(32) || pq(1952)。
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_VK_LEN);
        out.extend_from_slice(&self.ed.to_bytes());
        out.extend_from_slice(&self.pq.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() != HYBRID_VK_LEN {
            return Err(CoreError::Crypto(CryptoError::InvalidLength));
        }
        let mut ed_bytes = [0u8; 32];
        ed_bytes.copy_from_slice(&bytes[..32]);
        let ed = Ed25519VerifyingKey::from_bytes(&ed_bytes)?;
        let pq = MlDsaVerifyingKey::from_bytes(&bytes[32..])?;
        Ok(HybridVerifyingKey { ed, pq })
    }

    /// 鍵の識別子。SHA-256(エンコード列)。アカウント ID・端末 ID の基礎(§13)。
    pub fn key_id(&self) -> [u8; 32] {
        kamelio_crypto::hash::sha256(&self.to_bytes())
    }
}

/// エンコードされた検証鍵バイト列から key_id を計算するヘルパー。
/// デコードせずにコミットメントとの照合だけ行いたい場合に使う。
pub fn key_id_of_bytes(encoded_verifying_key: &[u8]) -> [u8; 32] {
    kamelio_crypto::hash::sha256(encoded_verifying_key)
}

impl HybridVerifyingKey {

    /// ハイブリッド署名を検証する。両方式とも成功した場合のみ Ok。
    pub fn verify(&self, label: &str, body: &[u8], sig: &HybridSignature) -> CoreResult<()> {
        let input = signed_input(label, body);
        self.ed
            .verify(&input[..], &sig.ed)
            .map_err(|_| CoreError::InvalidSignature)?;
        self.pq
            .verify(&input[..], label.as_bytes(), &sig.pq)
            .map_err(|_| CoreError::InvalidSignature)?;
        Ok(())
    }
}

/// ハイブリッド署名。固定長エンコード: ed(64) || pq(3309)。
#[derive(Clone)]
pub struct HybridSignature {
    ed: [u8; 64],
    pq: Vec<u8>,
}

impl HybridSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_SIG_LEN);
        out.extend_from_slice(&self.ed);
        out.extend_from_slice(&self.pq);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() != HYBRID_SIG_LEN {
            return Err(CoreError::Crypto(CryptoError::InvalidLength));
        }
        let mut ed = [0u8; 64];
        ed.copy_from_slice(&bytes[..64]);
        Ok(HybridSignature {
            ed,
            pq: bytes[64..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_sign_and_verify() {
        let sk = HybridSigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign("kamelio-profile-v1", b"body").unwrap();
        assert_eq!(sig.to_bytes().len(), HYBRID_SIG_LEN);
        vk.verify("kamelio-profile-v1", b"body", &sig).unwrap();
    }

    #[test]
    fn wrong_label_rejected() {
        let sk = HybridSigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign("kamelio-profile-v1", b"body").unwrap();
        assert!(matches!(
            vk.verify("kamelio-device-list-v1", b"body", &sig),
            Err(CoreError::InvalidSignature)
        ));
    }

    #[test]
    fn wrong_body_rejected() {
        let sk = HybridSigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign("kamelio-profile-v1", b"body").unwrap();
        assert!(vk.verify("kamelio-profile-v1", b"other", &sig).is_err());
    }

    #[test]
    fn tampered_pq_part_rejected() {
        let sk = HybridSigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign("kamelio-profile-v1", b"body").unwrap();
        let mut bytes = sig.to_bytes();
        // PQ 部分(末尾)を改ざん。
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let bad = HybridSignature::from_bytes(&bytes).unwrap();
        assert!(vk.verify("kamelio-profile-v1", b"body", &bad).is_err());
    }

    #[test]
    fn tampered_ed_part_rejected() {
        let sk = HybridSigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign("kamelio-profile-v1", b"body").unwrap();
        let mut bytes = sig.to_bytes();
        bytes[0] ^= 1;
        let bad = HybridSignature::from_bytes(&bytes).unwrap();
        assert!(vk.verify("kamelio-profile-v1", b"body", &bad).is_err());
    }

    #[test]
    fn vk_serialization_roundtrip() {
        let sk = HybridSigningKey::generate();
        let vk = sk.verifying_key();
        assert_eq!(vk.to_bytes().len(), HYBRID_VK_LEN);
        let restored = HybridVerifyingKey::from_bytes(&vk.to_bytes()).unwrap();
        assert_eq!(vk.key_id(), restored.key_id());
    }

    #[test]
    fn seed_roundtrip() {
        let sk = HybridSigningKey::generate();
        let ed_seed = sk.ed_seed();
        let pq_seed = sk.pq_seed();
        let restored = HybridSigningKey::from_seeds(&ed_seed, &pq_seed);
        assert_eq!(
            sk.verifying_key().key_id(),
            restored.verifying_key().key_id()
        );
    }

    #[test]
    fn label_body_boundary_unambiguous() {
        // ラベルに 0x00 を含まないので ("ab", "\x00cd") と ("ab\x00c"...) 系の
        // 衝突は起きない。入力構築の安定性だけ確認する。
        let a = signed_input("ab", b"cd");
        let b = signed_input("abc", b"d");
        assert_ne!(a, b);
    }
}
