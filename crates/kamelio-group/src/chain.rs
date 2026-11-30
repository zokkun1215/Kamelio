//! 送信鍵チェーン(一方向対称ラチェット)。
//!
//! Signal プロトコルの Sender Keys と同じ構造を、kamelio の暗号
//! プリミティブで構成する。チェーンは一方向で、過去のメッセージ鍵は
//! 現在の状態から逆算できない(ハッシュの一方向性による FS)。

use crate::error::{GroupError, GroupResult};
use kamelio_crypto::aead;
use kamelio_crypto::hkdf::hkdf;
use kamelio_crypto::mac::hmac_sha256;
use std::collections::HashMap;

/// スキップキャッシュの上限(1 チェーンあたり)。DoS 防止。
pub const MAX_SKIPPED: usize = 256;
/// 1 回の復号で許容する最大先読み数。
pub const MAX_FORWARD_JUMP: u64 = 512;

/// メッセージ鍵の導出。鍵と nonce を分離する。
fn derive_message_parts(seed: &[u8; 32]) -> ([u8; 32], aead::Nonce) {
    let mut key = [0u8; 32];
    hkdf(None, seed, b"kamelio-sk-msgkey-v1", &mut key).expect("32 bytes is a valid HKDF length");
    let mut nonce_raw = [0u8; 12];
    hkdf(None, seed, b"kamelio-sk-noncelv1", &mut nonce_raw).expect("12 bytes is valid");
    (key, nonce_raw)
}

/// チェーンの 1 ステップ。message seed と次のチェーン鍵を別ラベルで導出。
fn chain_step(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let msg_seed = hmac_sha256(chain_key, b"kamelio-sk-msg");
    let next = hmac_sha256(chain_key, b"kamelio-sk-chain");
    (msg_seed, next)
}

/// 送信用チェーン。メッセージごとに前進し、使用済み鍵は残らない。
pub struct SenderChain {
    /// 配布シード(配布メッセージに含める初期チェーン鍵)。
    pub seed: [u8; 32],
    chain_key: [u8; 32],
    iteration: u64,
}

impl SenderChain {
    pub fn generate() -> Self {
        let seed: [u8; 32] = kamelio_crypto::rng::random_bytes();
        SenderChain {
            seed,
            chain_key: seed,
            iteration: 0,
        }
    }

    /// 配布メッセージから自分のチェーンを復元する(送信者視点)。
    pub fn from_seed(seed: [u8; 32], iteration: u64) -> GroupResult<Self> {
        // iteration まで前進させる必要があるが、v1 では配布は iteration 0
        // で行う前提。再配布時は新しいシードを使う。
        if iteration != 0 {
            return Err(GroupError::IterationRollback);
        }
        Ok(SenderChain {
            seed,
            chain_key: seed,
            iteration: 0,
        })
    }

    /// 次のメッセージ鍵を生成してチェーンを前進させる。
    pub fn next_message_key(&mut self) -> (u64, [u8; 32], aead::Nonce) {
        let (seed, next) = chain_step(&self.chain_key);
        self.chain_key = next;
        let it = self.iteration;
        self.iteration += 1;
        let (key, nonce) = derive_message_parts(&seed);
        (it, key, nonce)
    }

    pub fn iteration(&self) -> u64 {
        self.iteration
    }

    /// 状態をエクスポートする(永続化用、秘密情報を含む)。
    pub fn export(&self) -> (u64, [u8; 32]) {
        (self.iteration, self.chain_key)
    }

    /// エクスポート状態から復元する。
    pub fn import(seed: [u8; 32], iteration: u64, chain_key: [u8; 32]) -> Self {
        SenderChain {
            seed,
            chain_key,
            iteration,
        }
    }

    /// 現在のチェーン鍵(永続化用)。
    pub fn chain_key(&self) -> [u8; 32] {
        self.chain_key
    }
}

/// 受信用チェーン。順序外メッセージのためにスキップした鍵を保持する。
pub struct ReceiverChain {
    chain_key: [u8; 32],
    iteration: u64,
    /// スキップした iteration のメッセージ鍵シード。
    skipped: HashMap<u64, [u8; 32]>,
}

impl ReceiverChain {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        ReceiverChain {
            chain_key: seed,
            iteration: 0,
            skipped: HashMap::new(),
        }
    }

    /// iteration `target` のメッセージ鍵を取り出す。
    ///
    /// チェーンは必要に応じて前進し、飛ばした分はキャッシュする。
    /// 取り出した鍵はキャッシュから除去され、再使用(リプレイ)は失敗する。
    pub fn message_key_for(&mut self, target: u64) -> GroupResult<([u8; 32], aead::Nonce)> {
        if let Some(seed) = self.skipped.remove(&target) {
            return Ok(derive_message_parts(&seed));
        }
        if target < self.iteration {
            // 過去に遡ることはできない(すでに消費済み)。
            return Err(GroupError::IterationRollback);
        }
        let jump = target - self.iteration;
        if jump > MAX_FORWARD_JUMP {
            return Err(GroupError::SkipCapacityExceeded);
        }
        while self.iteration < target {
            let (seed, next) = chain_step(&self.chain_key);
            if self.skipped.len() >= MAX_SKIPPED {
                return Err(GroupError::SkipCapacityExceeded);
            }
            self.skipped.insert(self.iteration, seed);
            self.chain_key = next;
            self.iteration += 1;
        }
        let (seed, next) = chain_step(&self.chain_key);
        self.chain_key = next;
        self.iteration += 1;
        Ok(derive_message_parts(&seed))
    }

    pub fn iteration(&self) -> u64 {
        self.iteration
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    /// 状態をエクスポートする(永続化用、秘密情報を含む)。
    pub fn export(&self) -> ([u8; 32], u64, Vec<(u64, [u8; 32])>) {
        (
            self.chain_key,
            self.iteration,
            self.skipped.iter().map(|(k, v)| (*k, *v)).collect(),
        )
    }

    /// エクスポート状態から復元する。
    pub fn import(chain_key: [u8; 32], iteration: u64, skipped: Vec<(u64, [u8; 32])>) -> Self {
        ReceiverChain {
            chain_key,
            iteration,
            skipped: skipped.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_roundtrip_keys_match() {
        let mut sender = SenderChain::generate();
        let seed = sender.seed;
        let mut receiver = ReceiverChain::from_seed(seed);
        for i in 0..5 {
            let (it, sk, sn) = sender.next_message_key();
            assert_eq!(it, i);
            let (rk, rn) = receiver.message_key_for(i).unwrap();
            assert_eq!(sk, rk);
            assert_eq!(sn, rn);
        }
    }

    #[test]
    fn out_of_order_delivery() {
        let mut sender = SenderChain::generate();
        let seed = sender.seed;
        let mut keys = Vec::new();
        for _ in 0..4 {
            keys.push(sender.next_message_key());
        }
        let mut receiver = ReceiverChain::from_seed(seed);
        // 3 → 0 → 2 → 1 の順で受信。
        for target in [3u64, 0, 2, 1] {
            let (rk, _) = receiver.message_key_for(target).unwrap();
            assert_eq!(rk, keys[target as usize].1);
        }
    }

    #[test]
    fn replay_rejected() {
        let mut sender = SenderChain::generate();
        let seed = sender.seed;
        sender.next_message_key();
        let mut receiver = ReceiverChain::from_seed(seed);
        receiver.message_key_for(0).unwrap();
        assert!(receiver.message_key_for(0).is_err(), "replay must fail");
    }

    #[test]
    fn forward_jump_limited() {
        let mut receiver = ReceiverChain::from_seed([1u8; 32]);
        assert!(receiver.message_key_for(MAX_FORWARD_JUMP + 10).is_err());
    }

    #[test]
    fn skip_capacity_enforced() {
        let mut receiver = ReceiverChain::from_seed([1u8; 32]);
        // 上限ちょうどまでは埋まる。
        assert!(receiver.message_key_for(MAX_SKIPPED as u64).is_ok());
    }
}
