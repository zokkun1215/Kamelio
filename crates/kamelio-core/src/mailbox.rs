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
//!
//! ## 証明 v2: 要求パラメータの束縛
//!
//! v1 の証明は (mailbox_id, op, challenge, expiry) だけを対象としており、
//! 要求の中身(受領確認・削除の対象 id、上書き登録の新しいケイパビリティ)を
//! 束縛していなかった。平文の経路上の攻撃者は、正規の上書き登録要求の
//! 新ケイパビリティを自分のものに差し替えたり、横取りした削除要求の証明で
//! 上書き登録を行ったりしてメールボックスを乗っ取れた。v2 では
//! 要求ごとに専用の操作タグと要求パラメータのダイジェストを証明に含める。

use crate::error::CoreResult;
use crate::labels;
use kamelio_crypto::hash::sha256;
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

}

/// 証明の対象となる要求(§18.4、証明 v2)。
///
/// 操作種別に加えて要求パラメータを証明に束縛する。証明は要求ごとに
/// 一意で、別の要求(対象 id の差し替え・上書き登録への流用)には使えない。
#[derive(Debug, Clone, Copy)]
pub enum ProofRequest<'a> {
    /// 暗号文の取得。
    Read,
    /// 受領確認。対象エンベロープ id の列(送信順)を束縛する。
    Ack(&'a [[u8; 32]]),
    /// 削除要求。対象エンベロープ id の列(送信順)を束縛する。
    Delete(&'a [[u8; 32]]),
    /// 既存メールボックスの鍵上書き。旧 delete ケイパビリティで証明し、
    /// 新しいケイパビリティ 3 つを束縛する。
    RegisterOverwrite {
        read: &'a [u8; 32],
        ack: &'a [u8; 32],
        delete: &'a [u8; 32],
    },
}

impl ProofRequest<'_> {
    /// この要求の証明に使うケイパビリティの種別。
    /// 上書き登録は旧 delete ケイパビリティ(メールボックスの最上位権限)で行う。
    pub fn capability(&self) -> MailboxOp {
        match self {
            ProofRequest::Read => MailboxOp::Read,
            ProofRequest::Ack(_) => MailboxOp::Ack,
            ProofRequest::Delete(_) | ProofRequest::RegisterOverwrite { .. } => MailboxOp::Delete,
        }
    }

    fn tag(&self) -> &'static [u8] {
        match self {
            ProofRequest::Read => b"read",
            ProofRequest::Ack(_) => b"ack",
            ProofRequest::Delete(_) => b"delete",
            ProofRequest::RegisterOverwrite { .. } => b"register-overwrite",
        }
    }

    /// 要求パラメータのダイジェスト。新ケイパビリティは秘密なので
    /// 中間バッファは再確保なしで確保しゼロ化する。
    fn params_digest(&self) -> [u8; 32] {
        const PREFIX: &[u8] = b"kamelio-mailbox-proof-params-v2";
        let tag = self.tag();
        let extra = match self {
            ProofRequest::Read => 0,
            ProofRequest::Ack(ids) | ProofRequest::Delete(ids) => 8 + ids.len() * 32,
            ProofRequest::RegisterOverwrite { .. } => 96,
        };
        let mut v = Zeroizing::new(Vec::with_capacity(
            PREFIX.len() + 1 + tag.len() + 1 + extra,
        ));
        v.extend_from_slice(PREFIX);
        v.push(0);
        v.extend_from_slice(tag);
        v.push(0);
        match self {
            ProofRequest::Read => {}
            ProofRequest::Ack(ids) | ProofRequest::Delete(ids) => {
                v.extend_from_slice(&(ids.len() as u64).to_be_bytes());
                for id in ids.iter() {
                    v.extend_from_slice(id);
                }
            }
            ProofRequest::RegisterOverwrite { read, ack, delete } => {
                v.extend_from_slice(&read[..]);
                v.extend_from_slice(&ack[..]);
                v.extend_from_slice(&delete[..]);
            }
        }
        sha256(&v)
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
    let node_len = u16::try_from(node_id.len())
        .map_err(|_| crate::error::CoreError::MalformedObject("node_id too long"))?;
    let mut context = Vec::with_capacity(node_id.len() + mailbox_id.len() + 2);
    context.extend_from_slice(&node_len.to_be_bytes());
    context.extend_from_slice(node_id);
    context.extend_from_slice(mailbox_id);
    Ok(derive_key32(None, master, op.domain(), &context)?)
}

/// 操作証明を計算する(証明 v2)。
///
/// proof = HMAC-SHA-256(cap_key, "kamelio-mailbox-proof-v2" || 0x00 ||
///     len(mailbox_id)32be || mailbox_id || op_tag || 0x00 ||
///     len(challenge)32be || challenge || expiry64be || params_digest)
///
/// `cap_key` は `req.capability()` のケイパビリティ鍵。
/// `challenge` はノードが発行する使い捨ての乱数で、リプレイを防ぐ。
/// `expiry` は証明の有効期限(エポック秒)。
pub fn prove(
    cap_key: &[u8; 32],
    mailbox_id: &[u8],
    req: &ProofRequest<'_>,
    challenge: &[u8],
    expiry: u64,
) -> [u8; HMAC_LEN] {
    hmac_sha256(cap_key, &proof_message(mailbox_id, req, challenge, expiry))
}

/// 操作証明を検証する(定数時間比較)。
pub fn verify_proof(
    cap_key: &[u8; 32],
    mailbox_id: &[u8],
    req: &ProofRequest<'_>,
    challenge: &[u8],
    expiry: u64,
    proof: &[u8; HMAC_LEN],
) -> bool {
    verify_hmac_sha256(
        cap_key,
        &proof_message(mailbox_id, req, challenge, expiry),
        proof,
    )
}

fn proof_message(
    mailbox_id: &[u8],
    req: &ProofRequest<'_>,
    challenge: &[u8],
    expiry: u64,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(mailbox_id.len() + challenge.len() + 96);
    v.extend_from_slice(b"kamelio-mailbox-proof-v2");
    v.push(0);
    // 長さは 32bit で符号化する(u16 切詰による境界のあいまいさを避ける)。
    v.extend_from_slice(&(mailbox_id.len() as u32).to_be_bytes());
    v.extend_from_slice(mailbox_id);
    v.extend_from_slice(req.tag());
    v.push(0);
    v.extend_from_slice(&(challenge.len() as u32).to_be_bytes());
    v.extend_from_slice(challenge);
    v.extend_from_slice(&expiry.to_be_bytes());
    v.extend_from_slice(&req.params_digest());
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prove_and_verify() {
        let master = [7u8; 32];
        let cap = derive_capability(&master, b"node1", b"mbox1", MailboxOp::Read).unwrap();
        let proof = prove(&cap, b"mbox1", &ProofRequest::Read, b"challenge", 9999);
        assert!(verify_proof(&cap, b"mbox1", &ProofRequest::Read, b"challenge", 9999, &proof));
    }

    #[test]
    fn ack_ids_are_bound() {
        // 受領確認の証明を別の id 集合に流用できない(未取得メッセージの消去防止)。
        let cap = derive_capability(&[7u8; 32], b"n", b"m", MailboxOp::Ack).unwrap();
        let ids = [[1u8; 32], [2u8; 32]];
        let proof = prove(&cap, b"m", &ProofRequest::Ack(&ids), b"c", 9999);
        assert!(verify_proof(&cap, b"m", &ProofRequest::Ack(&ids), b"c", 9999, &proof));
        let other = [[1u8; 32], [3u8; 32]];
        assert!(!verify_proof(&cap, b"m", &ProofRequest::Ack(&other), b"c", 9999, &proof));
        assert!(!verify_proof(&cap, b"m", &ProofRequest::Ack(&ids[..1]), b"c", 9999, &proof));
        let reordered = [[2u8; 32], [1u8; 32]];
        assert!(!verify_proof(&cap, b"m", &ProofRequest::Ack(&reordered), b"c", 9999, &proof));
    }

    #[test]
    fn delete_proof_cannot_authorize_overwrite() {
        // 横取りした削除要求の証明で上書き登録はできない(同じ delete 鍵でも)。
        let cap = derive_capability(&[7u8; 32], b"n", b"m", MailboxOp::Delete).unwrap();
        let ids = [[1u8; 32]];
        let del = prove(&cap, b"m", &ProofRequest::Delete(&ids), b"c", 9999);
        let caps = ([9u8; 32], [9u8; 32], [9u8; 32]);
        let req = ProofRequest::RegisterOverwrite {
            read: &caps.0,
            ack: &caps.1,
            delete: &caps.2,
        };
        assert!(!verify_proof(&cap, b"m", &req, b"c", 9999, &del));
    }

    #[test]
    fn overwrite_caps_are_bound() {
        // 正規の上書き登録の証明で、別の(攻撃者の)ケイパビリティは登録できない。
        let cap = derive_capability(&[7u8; 32], b"n", b"m", MailboxOp::Delete).unwrap();
        let mine = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let evil = ([1u8; 32], [2u8; 32], [4u8; 32]);
        let proof = prove(
            &cap,
            b"m",
            &ProofRequest::RegisterOverwrite { read: &mine.0, ack: &mine.1, delete: &mine.2 },
            b"c",
            9999,
        );
        assert!(verify_proof(
            &cap,
            b"m",
            &ProofRequest::RegisterOverwrite { read: &mine.0, ack: &mine.1, delete: &mine.2 },
            b"c",
            9999,
            &proof
        ));
        assert!(!verify_proof(
            &cap,
            b"m",
            &ProofRequest::RegisterOverwrite { read: &evil.0, ack: &evil.1, delete: &evil.2 },
            b"c",
            9999,
            &proof
        ));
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
        let proof = prove(&cap, b"m", &ProofRequest::Read, b"challenge1", 9999);
        assert!(!verify_proof(&cap, b"m", &ProofRequest::Read, b"challenge2", 9999, &proof));
    }

    #[test]
    fn wrong_op_rejected() {
        // read の証明を delete に流用できない(操作種別への束縛)。
        let master = [7u8; 32];
        let cap = derive_capability(&master, b"n", b"m", MailboxOp::Read).unwrap();
        let proof = prove(&cap, b"m", &ProofRequest::Read, b"c", 9999);
        assert!(!verify_proof(&cap, b"m", &ProofRequest::Delete(&[]), b"c", 9999, &proof));
    }

    #[test]
    fn tampered_proof_rejected() {
        let master = [7u8; 32];
        let cap = derive_capability(&master, b"n", b"m", MailboxOp::Read).unwrap();
        let mut proof = prove(&cap, b"m", &ProofRequest::Read, b"c", 9999);
        proof[0] ^= 1;
        assert!(!verify_proof(&cap, b"m", &ProofRequest::Read, b"c", 9999, &proof));
    }
}
