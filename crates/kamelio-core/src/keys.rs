//! 鍵階層(概要書 §13)。
//!
//! ```text
//! アカウントルート鍵 RK
//!    │
//!    ├── 次期ルート鍵 RK_next(オフライン保管、リカバリーフレーズから復元)
//!    │
//!    └── 端末ごと
//!         ├── 端末署名鍵 DK(ハイブリッド)
//!         ├── X25519鍵 IKX
//!         ├── ML-KEM鍵 PQ
//!         └── メールボックス認証鍵 MB
//! ```
//!
//! 端末鍵は各端末上で生成し、同じ秘密鍵素材を複数端末にコピーしない(§13.1)。

use crate::error::{CoreError, CoreResult};
use crate::hybrid::{HybridSigningKey, HybridVerifyingKey};
use kamelio_cbor::Value;
use kamelio_crypto::mlkem::{MlKemDecapsulationKey, DK_SEED_LEN};
use kamelio_crypto::x25519::{X25519PublicKey, X25519StaticSecret};
use zeroize::Zeroizing;

/// アカウント ID。ルート検証鍵の key_id(SHA-256)。
pub type AccountId = [u8; 32];

/// 端末 ID。端末検証鍵 key_id の先頭 16 バイト。
/// 64 ビットの生日攻撃余裕を見込んだ識別子で、秘密情報ではない。
pub type DeviceId = [u8; 16];

/// アカウントルート鍵。
///
/// メッセージ送受信には使わず、端末リスト・プロフィール・預け先リストの
/// 署名と端末の認証・失効・ルート鍵ローテーションに限定する(§13.2)。
pub struct RootKeys {
    signing: HybridSigningKey,
    /// 次期ルート検証鍵ハッシュへのコミットメント(§13.3)。
    /// ローテーション時に旧鍵が事前コミットしたハッシュと新鍵を照合する。
    next_root_commitment: [u8; 32],
}

impl RootKeys {
    /// `signing` を現行ルート鍵、`next` を次期ルート鍵として構築する。
    /// コミットメントは次期検証鍵の key_id(§13.3 の公開鍵ハッシュ相当)。
    pub fn new(signing: HybridSigningKey, next: &HybridVerifyingKey) -> Self {
        RootKeys {
            signing,
            next_root_commitment: next.key_id(),
        }
    }

    pub fn signing_key(&self) -> &HybridSigningKey {
        &self.signing
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        self.signing.verifying_key()
    }

    pub fn account_id(&self) -> AccountId {
        self.verifying_key().key_id()
    }

    pub fn next_root_commitment(&self) -> &[u8; 32] {
        &self.next_root_commitment
    }

    /// Vault 保存用にシリアライズする。
    pub fn to_secret_cbor(&self) -> Zeroizing<Value> {
        Zeroizing::new(Value::map(vec![
            ("ed_seed", Value::bytes(self.signing.ed_seed().to_vec())),
            ("pq_seed", Value::bytes(self.signing.pq_seed().to_vec())),
            (
                "next_commitment",
                Value::bytes(self.next_root_commitment.to_vec()),
            ),
        ]))
    }

    /// `next_commitment` は復元時に照合して検証する(改ざん検出)。
    pub fn from_secret_cbor(
        v: &Value,
        expected_next: &HybridVerifyingKey,
    ) -> CoreResult<Self> {
        let ed = v
            .get_bytes("ed_seed")
            .ok_or(CoreError::MalformedObject("root ed_seed"))?;
        let pq = v
            .get_bytes("pq_seed")
            .ok_or(CoreError::MalformedObject("root pq_seed"))?;
        if ed.len() != 32 || pq.len() != 32 {
            return Err(CoreError::MalformedObject("root seed length"));
        }
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut pq_seed = Zeroizing::new([0u8; 32]);
        ed_seed.copy_from_slice(ed);
        pq_seed.copy_from_slice(pq);
        let signing = HybridSigningKey::from_seeds(&ed_seed, &pq_seed);
        let stored = v
            .get_bytes("next_commitment")
            .ok_or(CoreError::MalformedObject("root next_commitment"))?;
        if stored != expected_next.key_id() {
            // 保管されていたコミットメントとリカバリー由来の次期鍵が一致しない。
            // ルート鍵ローテーション済みか、バックアップの改ざん・混線の可能性。
            return Err(CoreError::MalformedObject("next commitment mismatch"));
        }
        Ok(RootKeys::new(signing, expected_next))
    }
}

/// 端末鍵セット(§13.4)。すべて端末上で生成する。
pub struct DeviceKeys {
    /// 端末署名鍵(ハイブリッド)。
    signing: HybridSigningKey,
    /// X25519 鍵交換鍵 IKX。
    ikx: X25519StaticSecret,
    /// ML-KEM 鍵 PQ。
    pq: MlKemDecapsulationKey,
    /// メールボックス認証マスター秘密(端末別、§18.4)。
    mailbox_master: Zeroizing<[u8; 32]>,
    /// 生成エポック(秒)。
    created_epoch: u64,
}

impl DeviceKeys {
    /// 新しい端末鍵セットを生成する。
    pub fn generate(created_epoch: u64) -> Self {
        DeviceKeys {
            signing: HybridSigningKey::generate(),
            ikx: X25519StaticSecret::generate(),
            pq: MlKemDecapsulationKey::generate(),
            mailbox_master: Zeroizing::new(kamelio_crypto::rng::random_bytes()),
            created_epoch,
        }
    }

    pub fn signing_key(&self) -> &HybridSigningKey {
        &self.signing
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        self.signing.verifying_key()
    }

    pub fn device_id(&self) -> DeviceId {
        device_id_of(&self.verifying_key())
    }

    pub fn ikx_secret(&self) -> &X25519StaticSecret {
        &self.ikx
    }

    pub fn pq_secret(&self) -> &MlKemDecapsulationKey {
        &self.pq
    }

    pub fn mailbox_master(&self) -> &[u8; 32] {
        &self.mailbox_master
    }

    pub fn created_epoch(&self) -> u64 {
        self.created_epoch
    }

    /// 公開部分を取り出す(端末リストへの登録用)。
    pub fn public_keys(&self) -> DevicePublicKeys {
        DevicePublicKeys {
            verify: self.verifying_key(),
            ikx: self.ikx.public_key(),
            pq_encapsulation: self.pq.encapsulation_key().to_bytes(),
            created_epoch: self.created_epoch,
        }
    }

    /// Vault 保存用にシリアライズする。
    pub fn to_secret_cbor(&self) -> CoreResult<Zeroizing<Value>> {
        let pq_seed = self.pq.to_seed_bytes().map_err(CoreError::Crypto)?;
        Ok(Zeroizing::new(Value::map(vec![
            ("ed_seed", Value::bytes(self.signing.ed_seed().to_vec())),
            ("pq_sig_seed", Value::bytes(self.signing.pq_seed().to_vec())),
            ("ikx", Value::bytes(self.ikx.to_bytes().to_vec())),
            ("pq_kem_seed", Value::bytes(pq_seed.to_vec())),
            (
                "mailbox_master",
                Value::bytes(self.mailbox_master.to_vec()),
            ),
            ("created_epoch", Value::Uint(self.created_epoch)),
        ])))
    }

    pub fn from_secret_cbor(v: &Value) -> CoreResult<Self> {
        let get32 = |key: &str, what: &'static str| -> CoreResult<Zeroizing<[u8; 32]>> {
            let b = v.get_bytes(key).ok_or(CoreError::MalformedObject(what))?;
            if b.len() != 32 {
                return Err(CoreError::MalformedObject(what));
            }
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(b);
            Ok(out)
        };
        let ed_seed = get32("ed_seed", "device ed_seed")?;
        let pq_seed = get32("pq_sig_seed", "device pq_sig_seed")?;
        let ikx_bytes = get32("ikx", "device ikx")?;
        let kem_seed_bytes = v
            .get_bytes("pq_kem_seed")
            .ok_or(CoreError::MalformedObject("device pq_kem_seed"))?;
        if kem_seed_bytes.len() != DK_SEED_LEN {
            return Err(CoreError::MalformedObject("device pq_kem_seed length"));
        }
        let mut kem_seed = Zeroizing::new([0u8; DK_SEED_LEN]);
        kem_seed.copy_from_slice(kem_seed_bytes);
        let mailbox = get32("mailbox_master", "device mailbox_master")?;
        let created_epoch = v
            .get_uint("created_epoch")
            .ok_or(CoreError::MalformedObject("device created_epoch"))?;
        Ok(DeviceKeys {
            signing: HybridSigningKey::from_seeds(&ed_seed, &pq_seed),
            ikx: X25519StaticSecret::from_bytes(*ikx_bytes),
            pq: MlKemDecapsulationKey::from_seed_bytes(&kem_seed),
            mailbox_master: mailbox,
            created_epoch,
        })
    }
}

/// 端末の公開鍵セット。端末リスト(§17)に掲載される。
#[derive(Clone)]
pub struct DevicePublicKeys {
    pub verify: HybridVerifyingKey,
    pub ikx: X25519PublicKey,
    /// ML-KEM カプセル化鍵のエンコード列(1568 バイト)。
    pub pq_encapsulation: Vec<u8>,
    pub created_epoch: u64,
}

impl DevicePublicKeys {
    pub fn device_id(&self) -> DeviceId {
        device_id_of(&self.verify)
    }
}

/// 検証鍵から端末 ID を導出する。
pub fn device_id_of(vk: &HybridVerifyingKey) -> DeviceId {
    let id = vk.key_id();
    let mut out = [0u8; 16];
    out.copy_from_slice(&id[..16]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_keys_roundtrip() {
        let dk = DeviceKeys::generate(1_700_000_000);
        let cbor = dk.to_secret_cbor().unwrap();
        let restored = DeviceKeys::from_secret_cbor(&cbor).unwrap();
        assert_eq!(dk.device_id(), restored.device_id());
        assert_eq!(dk.created_epoch(), restored.created_epoch());
        assert_eq!(
            dk.public_keys().pq_encapsulation,
            restored.public_keys().pq_encapsulation
        );
    }

    #[test]
    fn device_id_stable() {
        let dk = DeviceKeys::generate(1);
        assert_eq!(dk.device_id(), dk.public_keys().device_id());
    }

    #[test]
    fn devices_are_independent() {
        let a = DeviceKeys::generate(1);
        let b = DeviceKeys::generate(1);
        assert_ne!(a.device_id(), b.device_id());
    }

    #[test]
    fn root_commitment_matches_next() {
        let current = HybridSigningKey::generate();
        let next = HybridSigningKey::generate();
        let root = RootKeys::new(current, &next.verifying_key());
        assert_eq!(root.next_root_commitment(), &next.verifying_key().key_id());
    }
}
