//! 送信鍵チェーン(一方向対称ラチェット)。
//!
//! Signal プロトコルの Sender Keys と同じ構造を、kamelio の暗号
//! プリミティブで構成する。チェーンは一方向で、過去のメッセージ鍵は
//! 現在の状態から逆算できない(ハッシュの一方向性による FS)。
//!
//! ## 前方秘匿性と初期シード
//!
//! 初期シード(iteration 0 のチェーン鍵)を保持し続けると、端末侵害時に
//! そのエポックの全メッセージ鍵が再導出でき FS が失われる。
//! - 受信チェーンはシードそのものを保持せず、重複配布の検出用に
//!   一方向のコミットメント([`seed_commitment`])だけを保持する
//! - 送信チェーンは v1 の配布形式(iteration 0 のシードを配る、ADR 0004)
//!   のためにエポック中だけ自分のシードを保持する。エポック更新で破棄される

use crate::error::{GroupError, GroupResult};
use kamelio_crypto::aead;
use kamelio_crypto::hkdf::hkdf;
use kamelio_crypto::mac::hmac_sha256;
use std::collections::HashMap;
use zeroize::Zeroizing;

/// スキップキャッシュの上限(1 チェーンあたり)。DoS 防止。
pub const MAX_SKIPPED: usize = 256;
/// 1 回の復号で許容する最大先読み数。
pub const MAX_FORWARD_JUMP: u64 = 512;

/// 初期シードの一方向コミットメント。重複配布の検出に使う。
///
/// シードから一方向に導出されるため、コミットメントからシード
/// (= チェーンの過去の鍵)は復元できない。
pub fn seed_commitment(seed: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(seed, b"kamelio-sk-seed-commitment-v1")
}

/// メッセージ鍵の導出。鍵と nonce を分離する。
/// 鍵は Zeroizing で返し、使用後の平文残存を防ぐ。
fn derive_message_parts(seed: &[u8; 32]) -> GroupResult<(Zeroizing<[u8; 32]>, aead::Nonce)> {
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf(None, seed, b"kamelio-sk-msgkey-v1", &mut key[..])?;
    let mut nonce_raw = [0u8; 12];
    hkdf(None, seed, b"kamelio-sk-noncelv1", &mut nonce_raw)?;
    Ok((key, nonce_raw))
}

/// チェーンの 1 ステップ。message seed と次のチェーン鍵を別ラベルで導出。
fn chain_step(chain_key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let msg_seed = Zeroizing::new(hmac_sha256(chain_key, b"kamelio-sk-msg"));
    let next = Zeroizing::new(hmac_sha256(chain_key, b"kamelio-sk-chain"));
    (msg_seed, next)
}

/// 送信用チェーン。メッセージごとに前進し、使用済み鍵は残らない。
/// チェーン鍵・シードは Zeroizing で保持し、ドロップ時に消去する。
pub struct SenderChain {
    /// 配布シード(配布メッセージに含める初期チェーン鍵)。
    /// v1 の配布形式のためエポック中のみ保持する(モジュール文書参照)。
    seed: Zeroizing<[u8; 32]>,
    chain_key: Zeroizing<[u8; 32]>,
    iteration: u64,
}

impl SenderChain {
    pub fn generate() -> Self {
        let seed = Zeroizing::new(kamelio_crypto::rng::random_bytes::<32>());
        SenderChain {
            chain_key: seed.clone(),
            seed,
            iteration: 0,
        }
    }

    /// 配布メッセージから自分のチェーンを復元する(送信者視点)。
    pub fn from_seed(seed: &[u8; 32], iteration: u64) -> GroupResult<Self> {
        // iteration まで前進させる必要があるが、v1 では配布は iteration 0
        // で行う前提。再配布時は新しいシードを使う。
        if iteration != 0 {
            return Err(GroupError::IterationRollback);
        }
        Ok(SenderChain {
            seed: Zeroizing::new(*seed),
            chain_key: Zeroizing::new(*seed),
            iteration: 0,
        })
    }

    /// 配布用シード(参照のみ。コピーは呼び出し側で Zeroizing に包むこと)。
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// 次のメッセージ鍵を生成してチェーンを前進させる。
    pub fn next_message_key(&mut self) -> GroupResult<(u64, Zeroizing<[u8; 32]>, aead::Nonce)> {
        let next_it = self
            .iteration
            .checked_add(1)
            .ok_or(GroupError::SkipCapacityExceeded)?;
        let (seed, next) = chain_step(&self.chain_key);
        let (key, nonce) = derive_message_parts(&seed)?;
        let it = self.iteration;
        self.chain_key = next;
        self.iteration = next_it;
        Ok((it, key, nonce))
    }

    pub fn iteration(&self) -> u64 {
        self.iteration
    }

    /// 状態をエクスポートする(永続化用、秘密情報を含む)。
    pub fn export(&self) -> (u64, Zeroizing<[u8; 32]>) {
        (self.iteration, self.chain_key.clone())
    }

    /// エクスポート状態から復元する。
    pub fn import(seed: &[u8; 32], iteration: u64, chain_key: &[u8; 32]) -> Self {
        SenderChain {
            seed: Zeroizing::new(*seed),
            chain_key: Zeroizing::new(*chain_key),
            iteration,
        }
    }
}

/// 受信用チェーン。順序外メッセージのためにスキップした鍵を保持する。
/// チェーン鍵とスキップ済みシードは Zeroizing で保持する。
pub struct ReceiverChain {
    chain_key: Zeroizing<[u8; 32]>,
    iteration: u64,
    /// スキップした iteration のメッセージ鍵シード。
    skipped: HashMap<u64, Zeroizing<[u8; 32]>>,
    /// 初期シードのコミットメント。重複配布の検出に使う(同じシードの
    /// 再インストールはチェーンの進行を巻き戻すリプレイ攻撃になりうるため
    /// 拒否する)。シード自体は FS のため保持しない。
    seed_commitment: [u8; 32],
}

impl ReceiverChain {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        ReceiverChain {
            chain_key: Zeroizing::new(*seed),
            iteration: 0,
            skipped: HashMap::new(),
            seed_commitment: seed_commitment(seed),
        }
    }

    /// このチェーンが `seed` から作られたものか(重複配布の検出用)。
    pub fn matches_seed(&self, seed: &[u8; 32]) -> bool {
        seed_commitment(seed) == self.seed_commitment
    }

    /// 初期シードのコミットメント(永続化用)。
    pub fn seed_commitment(&self) -> [u8; 32] {
        self.seed_commitment
    }

    /// iteration `target` のメッセージ鍵を取り出す。
    ///
    /// チェーンは必要に応じて前進し、飛ばした分はキャッシュする。
    /// 取り出した鍵はキャッシュから除去され、再使用(リプレイ)は失敗する。
    /// 失敗時は状態を変更しない(上限超過でチェーンを半端に進めない)。
    pub fn message_key_for(&mut self, target: u64) -> GroupResult<(Zeroizing<[u8; 32]>, aead::Nonce)> {
        if let Some(seed) = self.skipped.get(&target) {
            let parts = derive_message_parts(seed)?;
            self.skipped.remove(&target);
            return Ok(parts);
        }
        if target < self.iteration {
            // 過去に遡ることはできない(すでに消費済み)。
            return Err(GroupError::IterationRollback);
        }
        let jump = target - self.iteration;
        if jump > MAX_FORWARD_JUMP {
            return Err(GroupError::SkipCapacityExceeded);
        }
        // jump <= MAX_FORWARD_JUMP なので usize に収まる。
        if self.skipped.len().saturating_add(jump as usize) > MAX_SKIPPED {
            return Err(GroupError::SkipCapacityExceeded);
        }
        let next_it = target
            .checked_add(1)
            .ok_or(GroupError::SkipCapacityExceeded)?;
        while self.iteration < target {
            let (seed, next) = chain_step(&self.chain_key);
            self.skipped.insert(self.iteration, seed);
            self.chain_key = next;
            self.iteration += 1;
        }
        let (seed, next) = chain_step(&self.chain_key);
        let parts = derive_message_parts(&seed)?;
        self.chain_key = next;
        self.iteration = next_it;
        Ok(parts)
    }

    /// 復号失敗時に状態を汚さないよう、投機的実行用の複製を作る。
    pub(crate) fn clone_state(&self) -> Self {
        ReceiverChain {
            chain_key: self.chain_key.clone(),
            iteration: self.iteration,
            skipped: self.skipped.clone(),
            seed_commitment: self.seed_commitment,
        }
    }

    pub fn iteration(&self) -> u64 {
        self.iteration
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    /// 状態をエクスポートする(永続化用、秘密情報を含む)。
    /// 返り値: (チェーン鍵, iteration, スキップ済みシード, シードコミットメント)。
    #[allow(clippy::type_complexity)]
    pub fn export(
        &self,
    ) -> (
        Zeroizing<[u8; 32]>,
        u64,
        Vec<(u64, Zeroizing<[u8; 32]>)>,
        [u8; 32],
    ) {
        (
            self.chain_key.clone(),
            self.iteration,
            self.skipped.iter().map(|(k, v)| (*k, v.clone())).collect(),
            self.seed_commitment,
        )
    }

    /// エクスポート状態から復元する。スキップ数の上限を超える状態は拒否する。
    pub fn import(
        chain_key: &[u8; 32],
        iteration: u64,
        skipped: Vec<(u64, Zeroizing<[u8; 32]>)>,
        seed_commitment: [u8; 32],
    ) -> GroupResult<Self> {
        if skipped.len() > MAX_SKIPPED {
            return Err(GroupError::SkipCapacityExceeded);
        }
        Ok(ReceiverChain {
            chain_key: Zeroizing::new(*chain_key),
            iteration,
            skipped: skipped.into_iter().collect(),
            seed_commitment,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_roundtrip_keys_match() {
        let mut sender = SenderChain::generate();
        let seed = *sender.seed();
        let mut receiver = ReceiverChain::from_seed(&seed);
        for i in 0..5 {
            let (it, sk, sn) = sender.next_message_key().unwrap();
            assert_eq!(it, i);
            let (rk, rn) = receiver.message_key_for(i).unwrap();
            assert_eq!(*sk, *rk);
            assert_eq!(sn, rn);
        }
    }

    #[test]
    fn out_of_order_delivery() {
        let mut sender = SenderChain::generate();
        let seed = *sender.seed();
        let mut keys = Vec::new();
        for _ in 0..4 {
            keys.push(sender.next_message_key().unwrap());
        }
        let mut receiver = ReceiverChain::from_seed(&seed);
        // 3 → 0 → 2 → 1 の順で受信。
        for target in [3u64, 0, 2, 1] {
            let (rk, _) = receiver.message_key_for(target).unwrap();
            assert_eq!(*rk, *keys[target as usize].1);
        }
    }

    #[test]
    fn replay_rejected() {
        let mut sender = SenderChain::generate();
        let seed = *sender.seed();
        sender.next_message_key().unwrap();
        let mut receiver = ReceiverChain::from_seed(&seed);
        receiver.message_key_for(0).unwrap();
        assert!(receiver.message_key_for(0).is_err(), "replay must fail");
    }

    #[test]
    fn forward_jump_limited() {
        let mut receiver = ReceiverChain::from_seed(&[1u8; 32]);
        assert!(receiver.message_key_for(MAX_FORWARD_JUMP + 10).is_err());
    }

    #[test]
    fn skip_capacity_enforced() {
        let mut receiver = ReceiverChain::from_seed(&[1u8; 32]);
        // 上限ちょうどまでは埋まる。
        assert!(receiver.message_key_for(MAX_SKIPPED as u64).is_ok());
    }
}
