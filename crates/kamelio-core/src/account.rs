//! アカウント生成・復元・ルート鍵ローテーション(概要書 §13.2 / §13.6 / §25.1)。
//!
//! アカウント作成時にオフラインのルート鍵 RK を生成し、リカバリーフレーズ
//! (24 語)を利用者に示す。フレーズからは RK と RK_next の両方を復元できる
//! ようにドメイン分離で導出する(§13.6)。

use crate::error::{CoreError, CoreResult};
use crate::hybrid::{HybridSigningKey, HybridVerifyingKey};
use crate::keys::{AccountId, DeviceKeys, RootKeys};
use crate::objects::{DeviceList, DeviceListEntry, KeyRotation};
use crate::recovery::{derive_root_seeds, RecoveryPhrase};

/// アカウント。ルート鍵と、この端末の端末鍵を保持する。
pub struct Account {
    root: RootKeys,
    device: DeviceKeys,
    created_at: u64,
}

/// アカウント作成の結果。フレーズの表示は利用者の明示操作時のみ。
pub struct NewAccount {
    pub account: Account,
    pub recovery_phrase: RecoveryPhrase,
    /// 次期ルート鍵(オフライン保管用)。フレーズから復元できるので
    /// 通常は保持不要だが、ローテーション手続きのために返す。
    pub next_root: HybridSigningKey,
}

impl Account {
    /// 新しいアカウントを作成する(§25.1)。
    ///
    /// ルート鍵はデバイス上で生成し、有効期限は 2 年とする。
    /// リカバリーフレーズは一度だけ返し、通常の DB には保存しない想定。
    pub fn create(now: u64) -> CoreResult<NewAccount> {
        let (phrase, entropy) = RecoveryPhrase::generate();
        let seeds = derive_root_seeds(&entropy)?;
        Self::finish_create(&seeds, now).map(|(account, next_root)| NewAccount {
            account,
            recovery_phrase: phrase,
            next_root,
        })
    }

    /// リカバリーフレーズからアカウントを復元する(§25.3)。
    /// 端末鍵はフレーズに含まれないため新規生成する(§13.6)。
    pub fn restore(phrase: &RecoveryPhrase, now: u64) -> CoreResult<NewAccount> {
        let entropy = phrase.to_entropy()?;
        let seeds = derive_root_seeds(&entropy)?;
        // 復元時は同じフレーズを返す(表示は利用者の判断)。
        Self::finish_create(&seeds, now).map(|(account, next_root)| NewAccount {
            account,
            recovery_phrase: phrase.clone(),
            next_root,
        })
    }

    /// 既存の鍵素材から再構築する(Vault からの復元用)。
    pub fn from_parts(
        seeds: &crate::recovery::RecoverySeeds,
        device: DeviceKeys,
        created_at: u64,
    ) -> CoreResult<(Account, HybridSigningKey)> {
        let rk = HybridSigningKey::from_seeds(&seeds.rk_ed, &seeds.rk_pq);
        let rk_next = HybridSigningKey::from_seeds(&seeds.rk_next_ed, &seeds.rk_next_pq);
        let root = RootKeys::new(rk, &rk_next.verifying_key());
        Ok((
            Account {
                root,
                device,
                created_at,
            },
            rk_next,
        ))
    }

    fn finish_create(
        seeds: &crate::recovery::RecoverySeeds,
        now: u64,
    ) -> CoreResult<(Account, HybridSigningKey)> {
        let rk = HybridSigningKey::from_seeds(&seeds.rk_ed, &seeds.rk_pq);
        let rk_next = HybridSigningKey::from_seeds(&seeds.rk_next_ed, &seeds.rk_next_pq);
        let root = RootKeys::new(rk, &rk_next.verifying_key());
        let device = DeviceKeys::generate(now);
        Ok((
            Account {
                root,
                device,
                created_at: now,
            },
            rk_next,
        ))
    }

    pub fn account_id(&self) -> AccountId {
        self.root.account_id()
    }

    pub fn root(&self) -> &RootKeys {
        &self.root
    }

    pub fn device(&self) -> &DeviceKeys {
        &self.device
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    /// この端末だけを含む初期端末リストを組み立てる(§17)。
    /// 署名は呼び出し側で `SignedObject::sign` を使って行う。
    pub fn initial_device_list(
        &self,
        now: u64,
        ttl_secs: u64,
    ) -> DeviceList {
        let pk = self.device.public_keys();
        DeviceList {
            account: self.account_id(),
            version: 1,
            created_at: now,
            expires_at: now.saturating_add(ttl_secs),
            next_root_commitment: *self.root.next_root_commitment(),
            devices: vec![DeviceListEntry {
                device_id: pk.device_id(),
                verify_key: pk.verify.to_bytes(),
                ikx_public: pk.ikx.to_bytes(),
                pq_encapsulation: pk.pq_encapsulation,
                added_epoch: now,
            }],
            retired_devices: Vec::new(),
        }
    }

    /// ルート鍵ローテーションを組み立てる(§13.3)。
    ///
    /// 旧ルート鍵で署名する対象であり、`new_next_signing` は新しい次期
    /// ルート鍵(この時点で新たに生成する)。新ルート鍵は、旧端末リストで
    /// コミットされていた RK_next であることを検証側で確認する。
    pub fn build_rotation(
        &self,
        next_root: &HybridSigningKey,
        new_next_signing: &HybridSigningKey,
        version: u64,
        now: u64,
    ) -> CoreResult<KeyRotation> {
        // コミットメントと RK_next が一致することを確認(§13.3)。
        if &next_root.verifying_key().key_id() != self.root.next_root_commitment() {
            return Err(CoreError::MalformedObject(
                "next root does not match commitment",
            ));
        }
        Ok(KeyRotation {
            account: self.account_id(),
            version,
            created_at: now,
            old_root_key: self.root.verifying_key().to_bytes(),
            new_root_key: next_root.verifying_key().to_bytes(),
            new_next_commitment: new_next_signing.verifying_key().key_id(),
        })
    }
}

impl NewAccount {
    /// 復元したルート鍵がフレーズ由来と一致することの自己検証用。
    pub fn root_verifying_key(&self) -> HybridVerifyingKey {
        self.account.root.verifying_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::{SignedObject, DEVICE_LIST_DEFAULT_TTL_SECS};

    #[test]
    fn create_account_and_device_list() {
        let na = Account::create(1000).unwrap();
        let list = na.account.initial_device_list(1000, DEVICE_LIST_DEFAULT_TTL_SECS);
        assert_eq!(list.version, 1);
        assert_eq!(list.devices.len(), 1);
        // 初期端末リストにルート鍵で署名できる。
        let obj = SignedObject::sign(list, na.account.root().signing_key()).unwrap();
        obj.verify(&na.root_verifying_key()).unwrap();
    }

    #[test]
    fn restore_yields_same_root() {
        let na = Account::create(1000).unwrap();
        let original_root_id = na.account.account_id();

        let restored = Account::restore(&na.recovery_phrase, 2000).unwrap();
        // 同じルート鍵(= アカウント ID)が復元される(§13.6)。
        assert_eq!(restored.account.account_id(), original_root_id);
        // 端末鍵はフレーズに含まれないので別物(§13.6)。
        assert_ne!(
            restored.account.device().device_id(),
            na.account.device().device_id()
        );
        // RK_next も同じ。
        assert_eq!(
            restored.next_root.verifying_key().key_id(),
            na.next_root.verifying_key().key_id()
        );
    }

    #[test]
    fn rotation_validates_commitment() {
        let na = Account::create(1000).unwrap();
        let new_next = HybridSigningKey::generate();
        let rot = na
            .account
            .build_rotation(&na.next_root, &new_next, 2, 1500)
            .unwrap();
        // 新ルート鍵は RK_next(= 旧コミットメント)でなければならない。
        assert_eq!(
            crate::hybrid::key_id_of_bytes(&rot.new_root_key),
            *na.account.root().next_root_commitment()
        );
        assert_eq!(rot.new_next_commitment, new_next.verifying_key().key_id());
        // ルート鍵で署名して検証できる。
        let obj = SignedObject::sign(rot, na.account.root().signing_key()).unwrap();
        obj.verify(&na.root_verifying_key()).unwrap();
    }

    #[test]
    fn rotation_rejects_wrong_next_key() {
        let na = Account::create(1000).unwrap();
        let wrong_next = HybridSigningKey::generate();
        let new_next = HybridSigningKey::generate();
        assert!(na
            .account
            .build_rotation(&wrong_next, &new_next, 2, 1500)
            .is_err());
    }

    #[test]
    fn phrase_is_24_words() {
        let na = Account::create(1000).unwrap();
        assert_eq!(na.recovery_phrase.as_str().split_whitespace().count(), 24);
    }
}
