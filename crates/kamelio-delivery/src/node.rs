//! メールボックスノードの保管・認証ロジック(§18)。
//!
//! 時刻はテスト容易性のため引数で受け取る。ネットワーク実装時は
//! システム時刻を渡せばよい。

use kamelio_core::mailbox::{self, MailboxOp};
use kamelio_crypto::hash::sha256;
use kamelio_crypto::mac::HMAC_LEN;
use std::collections::HashMap;

/// エンベロープ(blob)の最大サイズ。1 MiB。
/// 大きなメディアは添付として別途扱う(§21)。
pub const MAX_BLOB_LEN: usize = 1024 * 1024;
/// メールボックスあたりの保管上限。
pub const MAX_ENVELOPES_PER_MAILBOX: usize = 1024;
/// チャレンジの有効期間(秒)。
pub const CHALLENGE_TTL_SECS: u64 = 60;

#[derive(Debug, PartialEq)]
pub enum DeliveryError {
    /// 未知のメールボックス。
    UnknownMailbox,
    /// 証明の検証失敗(鍵不一致・改ざん・操作違い)。
    ProofInvalid,
    /// チャレンジが未知・消費済み・期限切れ。
    ChallengeInvalid,
    /// 証明の有効期限切れ。
    ProofExpired,
    /// サイズ・個数の上限超過。
    CapacityExceeded,
    /// 対象エンベロープが存在しない。
    UnknownEnvelope,
    /// オブジェクトの版が巻き戻っている(配布層の巻き戻し防止)。
    VersionRollback,
}

impl std::fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for DeliveryError {}

pub type DeliveryResult<T> = Result<T, DeliveryError>;

/// メールボックスに登録されるケイパビリティ鍵(操作ごとに分離、§18.4)。
#[derive(Clone)]
pub struct Caps {
    pub read: [u8; 32],
    pub ack: [u8; 32],
    pub delete: [u8; 32],
}

/// 保管されたエンベロープ。blob はノードにとって不透明な暗号文。
#[derive(Clone, Debug)]
pub struct Envelope {
    /// 内容ハッシュによる識別子。重複検出にも使う。
    pub id: [u8; 32],
    pub blob: Vec<u8>,
    pub deposited_at: u64,
    pub expires_at: u64,
}

impl Envelope {
    /// 新しいエンベロープを作る。id は内容ハッシュ。
    pub fn new(blob: Vec<u8>, deposited_at: u64, expires_at: u64) -> Self {
        Envelope {
            id: sha256(&blob),
            blob,
            deposited_at,
            expires_at,
        }
    }
}

struct Mailbox {
    caps: Caps,
    envelopes: Vec<Envelope>,
}

/// メールボックスノード。
pub struct MailboxNode {
    mailboxes: HashMap<Vec<u8>, Mailbox>,
    /// 発行済みチャレンジ。消費時に削除する(使い捨て)。
    challenges: HashMap<[u8; 32], u64>,
    /// 公開オブジェクトストア(§7.2/§19.1)。
    pub objects: crate::objects::ObjectStore,
}

impl Default for MailboxNode {
    fn default() -> Self {
        Self::new()
    }
}

impl MailboxNode {
    pub fn new() -> Self {
        MailboxNode {
            mailboxes: HashMap::new(),
            challenges: HashMap::new(),
            objects: crate::objects::ObjectStore::new(),
        }
    }

    /// メールボックスを登録する。端末との初期登録手続きでケイパビリティ
    /// 鍵を共有する(登録自体の認証はネットワーク層の責務)。
    pub fn register(&mut self, mailbox_id: &[u8], caps: Caps) {
        self.mailboxes.insert(
            mailbox_id.to_vec(),
            Mailbox {
                caps,
                envelopes: Vec::new(),
            },
        );
    }

    /// チャレンジを発行する(§18.4: ノード発行の使い捨て乱数)。
    /// 返り値は `(challenge, expiry)`。
    pub fn issue_challenge(&mut self, now: u64) -> ([u8; 32], u64) {
        let challenge: [u8; 32] = kamelio_crypto::rng::random_bytes();
        let expiry = now + CHALLENGE_TTL_SECS;
        self.challenges.insert(challenge, expiry);
        (challenge, expiry)
    }

    /// 暗号文を預ける。送信側は認証なしで預けられる
    /// (スパム対策のレート制限はネットワーク層の責務)。
    pub fn deposit(
        &mut self,
        mailbox_id: &[u8],
        blob: Vec<u8>,
        now: u64,
        expires_at: u64,
    ) -> DeliveryResult<[u8; 32]> {
        if blob.len() > MAX_BLOB_LEN {
            return Err(DeliveryError::CapacityExceeded);
        }
        let mbox = self
            .mailboxes
            .get_mut(mailbox_id)
            .ok_or(DeliveryError::UnknownMailbox)?;
        if mbox.envelopes.len() >= MAX_ENVELOPES_PER_MAILBOX {
            return Err(DeliveryError::CapacityExceeded);
        }
        let env = Envelope::new(blob, now, expires_at);
        let id = env.id;
        // 同一内容の重複保管はしない(§7.3: 重複は受信側でも排除するが、
        // ノード側で無駄な保管を増やさない)。
        if !mbox.envelopes.iter().any(|e| e.id == id) {
            mbox.envelopes.push(env);
        }
        Ok(id)
    }

    /// 暗号文を取得する(Read)。取得しても削除はしない(§7.3)。
    pub fn fetch(
        &mut self,
        mailbox_id: &[u8],
        challenge: &[u8; 32],
        expiry: u64,
        proof: &[u8; HMAC_LEN],
        now: u64,
    ) -> DeliveryResult<Vec<Envelope>> {
        let caps = self.verify(mailbox_id, challenge, expiry, proof, MailboxOp::Read, now)?;
        let _ = caps;
        let mbox = self
            .mailboxes
            .get_mut(mailbox_id)
            .ok_or(DeliveryError::UnknownMailbox)?;
        // 期限切れは purge してから返す。
        mbox.envelopes.retain(|e| e.expires_at > now);
        Ok(mbox.envelopes.clone())
    }

    /// 受領確認(Ack)。確認済みのエンベロープを削除する。
    /// 「受信端末で復号と認証が成功した」(§7.3)あとに送る想定だが、
    /// ノードはその真偽を検証できない。E2EE 受領確認は別途セッション層で。
    pub fn ack(
        &mut self,
        mailbox_id: &[u8],
        envelope_ids: &[[u8; 32]],
        challenge: &[u8; 32],
        expiry: u64,
        proof: &[u8; HMAC_LEN],
        now: u64,
    ) -> DeliveryResult<usize> {
        self.verify(mailbox_id, challenge, expiry, proof, MailboxOp::Ack, now)?;
        self.remove_envelopes(mailbox_id, envelope_ids)
    }

    /// 削除要求(Delete)。撤回(§22.1)や自動削除(§22.2)に使う。
    pub fn delete(
        &mut self,
        mailbox_id: &[u8],
        envelope_ids: &[[u8; 32]],
        challenge: &[u8; 32],
        expiry: u64,
        proof: &[u8; HMAC_LEN],
        now: u64,
    ) -> DeliveryResult<usize> {
        self.verify(mailbox_id, challenge, expiry, proof, MailboxOp::Delete, now)?;
        self.remove_envelopes(mailbox_id, envelope_ids)
    }

    fn remove_envelopes(
        &mut self,
        mailbox_id: &[u8],
        ids: &[[u8; 32]],
    ) -> DeliveryResult<usize> {
        let mbox = self
            .mailboxes
            .get_mut(mailbox_id)
            .ok_or(DeliveryError::UnknownMailbox)?;
        let before = mbox.envelopes.len();
        mbox.envelopes.retain(|e| !ids.contains(&e.id));
        Ok(before - mbox.envelopes.len())
    }

    /// 証明を検証する。チャレンジは成否にかかわらず消費する。
    fn verify(
        &mut self,
        mailbox_id: &[u8],
        challenge: &[u8; 32],
        expiry: u64,
        proof: &[u8; HMAC_LEN],
        op: MailboxOp,
        now: u64,
    ) -> DeliveryResult<()> {
        // チャレンジは一度きり。取り出して消費する。
        let ch_expiry = self
            .challenges
            .remove(challenge)
            .ok_or(DeliveryError::ChallengeInvalid)?;
        if now >= ch_expiry || expiry != ch_expiry {
            return Err(DeliveryError::ChallengeInvalid);
        }
        if now >= expiry {
            return Err(DeliveryError::ProofExpired);
        }
        let mbox = self
            .mailboxes
            .get(mailbox_id)
            .ok_or(DeliveryError::UnknownMailbox)?;
        let cap = match op {
            MailboxOp::Read => &mbox.caps.read,
            MailboxOp::Ack => &mbox.caps.ack,
            MailboxOp::Delete => &mbox.caps.delete,
        };
        if !mailbox::verify_proof(cap, mailbox_id, op, challenge, expiry, proof) {
            return Err(DeliveryError::ProofInvalid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (MailboxNode, Vec<u8>, [u8; 32]) {
        let mut node = MailboxNode::new();
        let master = [7u8; 32];
        let mbox = b"mbox-1".to_vec();
        let caps = Caps {
            read: *mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Read).unwrap(),
            ack: *mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Ack).unwrap(),
            delete: *mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Delete)
                .unwrap(),
        };
        node.register(&mbox, caps);
        (node, mbox, master)
    }

    fn prove_for(master: &[u8; 32], mbox: &[u8], op: MailboxOp, ch: &[u8; 32], exp: u64) -> [u8; HMAC_LEN] {
        let cap = mailbox::derive_capability(master, b"node-1", mbox, op).unwrap();
        mailbox::prove(&cap, mbox, op, ch, exp)
    }

    #[test]
    fn deposit_fetch_ack_flow() {
        let (mut node, mbox, master) = setup();
        let id = node.deposit(&mbox, b"ciphertext".to_vec(), 1000, 2000).unwrap();

        let (ch, exp) = node.issue_challenge(1000);
        let proof = prove_for(&master, &mbox, MailboxOp::Read, &ch, exp);
        let envs = node.fetch(&mbox, &ch, exp, &proof, 1001).unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].id, id);
        // 取得しても消えない(§7.3)。
        let (ch2, exp2) = node.issue_challenge(1002);
        let proof2 = prove_for(&master, &mbox, MailboxOp::Read, &ch2, exp2);
        assert_eq!(node.fetch(&mbox, &ch2, exp2, &proof2, 1002).unwrap().len(), 1);

        // Ack で削除される。
        let (ch3, exp3) = node.issue_challenge(1003);
        let proof3 = prove_for(&master, &mbox, MailboxOp::Ack, &ch3, exp3);
        assert_eq!(node.ack(&mbox, &[id], &ch3, exp3, &proof3, 1003).unwrap(), 1);
        let (ch4, exp4) = node.issue_challenge(1004);
        let proof4 = prove_for(&master, &mbox, MailboxOp::Read, &ch4, exp4);
        assert!(node.fetch(&mbox, &ch4, exp4, &proof4, 1004).unwrap().is_empty());
    }

    #[test]
    fn wrong_proof_rejected() {
        let (mut node, mbox, master) = setup();
        node.deposit(&mbox, b"x".to_vec(), 1000, 2000).unwrap();
        let (ch, exp) = node.issue_challenge(1000);
        // read の証明は正しい操作で作る必要がある。delete 用鍵の証明で read はできない。
        let delete_cap = mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Delete).unwrap();
        let bad = mailbox::prove(&delete_cap, &mbox, MailboxOp::Delete, &ch, exp);
        assert!(matches!(
            node.fetch(&mbox, &ch, exp, &bad, 1000),
            Err(DeliveryError::ProofInvalid)
        ));
    }

    #[test]
    fn challenge_single_use() {
        let (mut node, mbox, master) = setup();
        node.deposit(&mbox, b"x".to_vec(), 1000, 2000).unwrap();
        let (ch, exp) = node.issue_challenge(1000);
        let proof = prove_for(&master, &mbox, MailboxOp::Read, &ch, exp);
        node.fetch(&mbox, &ch, exp, &proof, 1000).unwrap();
        // 同じチャレンジの再利用はリプレイとして拒否(§18.4)。
        assert!(matches!(
            node.fetch(&mbox, &ch, exp, &proof, 1000),
            Err(DeliveryError::ChallengeInvalid)
        ));
    }

    #[test]
    fn failed_proof_still_consumes_challenge() {
        // 総当たり対策: 証明が間違っていてもチャレンジは消費する。
        let (mut node, mbox, master) = setup();
        let (ch, exp) = node.issue_challenge(1000);
        let mut bad = prove_for(&master, &mbox, MailboxOp::Read, &ch, exp);
        bad[0] ^= 1;
        assert!(node.fetch(&mbox, &ch, exp, &bad, 1000).is_err());
        let good = prove_for(&master, &mbox, MailboxOp::Read, &ch, exp);
        assert!(matches!(
            node.fetch(&mbox, &ch, exp, &good, 1000),
            Err(DeliveryError::ChallengeInvalid)
        ));
    }

    #[test]
    fn expiry_enforced() {
        let (mut node, mbox, master) = setup();
        node.deposit(&mbox, b"x".to_vec(), 1000, 1500).unwrap();
        let (ch, exp) = node.issue_challenge(1600);
        let proof = prove_for(&master, &mbox, MailboxOp::Read, &ch, exp);
        // 期限切れのエンベロープは返さない。
        assert!(node.fetch(&mbox, &ch, exp, &proof, 1601).unwrap().is_empty());
    }

    #[test]
    fn delete_op_for_revoke() {
        let (mut node, mbox, master) = setup();
        let id = node.deposit(&mbox, b"to-revoke".to_vec(), 1000, 2000).unwrap();
        let (ch, exp) = node.issue_challenge(1000);
        let proof = prove_for(&master, &mbox, MailboxOp::Delete, &ch, exp);
        assert_eq!(node.delete(&mbox, &[id], &ch, exp, &proof, 1000).unwrap(), 1);
    }

    #[test]
    fn duplicate_deposit_deduped() {
        let (mut node, mbox, _) = setup();
        node.deposit(&mbox, b"same".to_vec(), 1000, 2000).unwrap();
        node.deposit(&mbox, b"same".to_vec(), 1001, 2000).unwrap();
        let m = node.mailboxes.get(&mbox).unwrap();
        assert_eq!(m.envelopes.len(), 1);
    }

    #[test]
    fn capacity_enforced() {
        let (mut node, mbox, _) = setup();
        let big = vec![0u8; MAX_BLOB_LEN + 1];
        assert!(matches!(
            node.deposit(&mbox, big, 1000, 2000),
            Err(DeliveryError::CapacityExceeded)
        ));
    }

    #[test]
    fn unknown_mailbox_rejected() {
        let (mut node, _mbox, master) = setup();
        let (ch, exp) = node.issue_challenge(1000);
        let cap = mailbox::derive_capability(&master, b"node-1", b"other", MailboxOp::Read).unwrap();
        let proof = mailbox::prove(&cap, b"other", MailboxOp::Read, &ch, exp);
        assert!(matches!(
            node.fetch(b"other", &ch, exp, &proof, 1000),
            Err(DeliveryError::UnknownMailbox)
        ));
    }
}
