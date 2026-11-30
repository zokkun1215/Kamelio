//! 端末別メールボックス認証(概要書 §18.4)。
//!
//! 従来の全端末共通メールボックス認証マスター秘密は採用しない。
//! 端末ごとに独立した認証秘密(マスター)を生成し、用途ごとの鍵は HKDF で
//! 分離する。
//!
//! ```text
//! 端末のメールボックスマスター秘密
//!    ├── Read Capability
//!    ├── Ack Capability
//!    └── Delete Capability
//! ```
//!
//! 取得・受領確認・削除要求の証明は、預け先・メールボックス ID・操作種別・
//! チャレンジに束縛する(§18.4)。対称鍵ベースのケイパビリティであり、
//! ノードは端末と同じ鍵を(配送時の登録で)共有している前提。

use crate::error::CoreResult;
use crate::labels;
use kamelio_crypto::hkdf::derive_key32;
use kamelio_crypto::mac::{hmac_sha256, verify_hmac_sha256, HMAC_LEN};
use zeroize::Zeroizing;

/// メールボックスの操作種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxOp {
    /// 暗号文の取得。
    Read,
    /// 受領確認。
    Ack,
    /// 削除要求。
    Delete,
}

impl MailboxOp {
    fn domain(&self) -> &'static str {
        match self {
            MailboxOp::Read => labels::KDF_MAILBOX_CAP_READ,
            MailboxOp::Ack => labels::KDF_MAILBOX_CAP_ACK,
            MailboxOp::Delete => labels::KDF_MAILBOX_CAP_DELETE,
        }
    }

    fn tag(&self) -> &'static [u8] {
        match self {
            MailboxOp::Read => b"read",
            MailboxOp::Ack => b"ack",
            MailboxOp::Delete => b"delete",
        }
    }
}

/// 端末のメールボックスマスター秘密から、預け先・操作ごとの
/// ケイパビリティ鍵を導出する。
///
/// `node_id` と `mailbox_id` に束縛するため、鍵は預け先ごとに異なり、
/// 1 つのノードの鍵が漏れても他の預け先には使えない(§7.2 の
/// 配送用識別子分離と同じ発想)。
pub fn derive_capability(
    master: &[u8; 32],
    node_id: &[u8],
    mailbox_id: &[u8],
    op: MailboxOp,
) -> CoreResult<Zeroizing<[u8; 32]>> {
    let mut context = Vec::with_capacity(node_id.len() + mailbox_id.len() + 2);
    context.extend_from_slice(&(node_id.len() as u16).to_be_bytes());
    context.extend_from_slice(node_id);
    context.extend_from_slice(mailbox_id);
    Ok(derive_key32(None, master, op.domain(), &context)?)
}

/// 操作証明を計算する。
///
/// proof = HMAC-SHA-256(cap_key, mailbox_id || op || challenge || expiry_be)
///
/// `challenge` はノードが発行する使い捨ての乱数で、リプレイを防ぐ。
/// `expiry` は証明の有効期限(エポック秒)。
pub fn prove(
    cap_key: &[u8; 32],
    mailbox_id: &[u8],
    op: MailboxOp,
    challenge: &[u8],
    expiry: u64,
) -> [u8; HMAC_LEN] {
    hmac_sha256(cap_key, &proof_message(mailbox_id, op, challenge, expiry))
}

/// 操作証明を検証する(定数時間比較)。
pub fn verify_proof(
    cap_key: &[u8; 32],
    mailbox_id: &[u8],
    op: MailboxOp,
    challenge: &[u8],
    expiry: u64,
    proof: &[u8; HMAC_LEN],
) -> bool {
    verify_hmac_sha256(
        cap_key,
        &proof_message(mailbox_id, op, challenge, expiry),
        proof,
    )
}

fn proof_message(mailbox_id: &[u8], op: MailboxOp, challenge: &[u8], expiry: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(mailbox_id.len() + challenge.len() + 32);
    v.extend_from_slice(b"kamelio-mailbox-proof-v1");
    v.push(0);
    v.extend_from_slice(&(mailbox_id.len() as u16).to_be_bytes());
    v.extend_from_slice(mailbox_id);
    v.extend_from_slice(op.tag());
    v.push(0);
    v.extend_from_slice(&(challenge.len() as u16).to_be_bytes());
    v.extend_from_slice(challenge);
    v.extend_from_slice(&expiry.to_be_bytes());
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prove_and_verify() {
        let master = [7u8; 32];
        let cap = derive_capability(&master, b"node1", b"mbox1", MailboxOp::Read).unwrap();
        let proof = prove(&cap, b"mbox1", MailboxOp::Read, b"challenge", 9999);
        assert!(verify_proof(&cap, b"mbox1", MailboxOp::Read, b"challenge", 9999, &proof));
    }

    #[test]
    fn ops_are_separated() {
        // 同じマスターでも操作ごとに鍵が違う(§18.4: 用途ごとの鍵は HKDF で分離)。
        let master = [7u8; 32];
        let r = derive_capability(&master, b"n", b"m", MailboxOp::Read).unwrap();
        let a = derive_capability(&master, b"n", b"m", MailboxOp::Ack).unwrap();
        let d = derive_capability(&master, b"n", b"m", MailboxOp::Delete).unwrap();
        assert_ne!(r, a);
        assert_ne!(a, d);
        assert_ne!(r, d);
    }

    #[test]
    fn nodes_are_separated() {
        let master = [7u8; 32];
        let n1 = derive_capability(&master, b"node1", b"m", MailboxOp::Read).unwrap();
        let n2 = derive_capability(&master, b"node2", b"m", MailboxOp::Read).unwrap();
        assert_ne!(n1, n2);
    }

    #[test]
    fn wrong_challenge_rejected() {
        let master = [7u8; 32];
        let cap = derive_capability(&master, b"n", b"m", MailboxOp::Read).unwrap();
        let proof = prove(&cap, b"m", MailboxOp::Read, b"challenge1", 9999);
        assert!(!verify_proof(&cap, b"m", MailboxOp::Read, b"challenge2", 9999, &proof));
    }

    #[test]
    fn wrong_op_rejected() {
        // read の証明を delete に流用できない(操作種別への束縛)。
        let master = [7u8; 32];
        let cap = derive_capability(&master, b"n", b"m", MailboxOp::Read).unwrap();
        let proof = prove(&cap, b"m", MailboxOp::Read, b"c", 9999);
        assert!(!verify_proof(&cap, b"m", MailboxOp::Delete, b"c", 9999, &proof));
    }

    #[test]
    fn tampered_proof_rejected() {
        let master = [7u8; 32];
        let cap = derive_capability(&master, b"n", b"m", MailboxOp::Read).unwrap();
        let mut proof = prove(&cap, b"m", MailboxOp::Read, b"c", 9999);
        proof[0] ^= 1;
        assert!(!verify_proof(&cap, b"m", MailboxOp::Read, b"c", 9999, &proof));
    }
}
