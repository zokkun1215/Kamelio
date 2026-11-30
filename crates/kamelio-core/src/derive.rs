//! 用途別鍵導出(概要書 §12.3)。
//!
//! ```text
//! Root Secret
//!    ├── Message Encryption Key
//!    ├── Header Encryption Key
//!    ├── Attachment Encryption Key
//!    ├── Database Encryption Key
//!    ├── Backup Encryption Key
//!    └── Mailbox Authentication Key
//! ```
//!
//! 同じ秘密値を異なる用途に直接使い回さない。すべて HKDF-SHA-256 で
//! ドメインラベルにより分離する。

use crate::error::CoreResult;
use crate::labels;
use kamelio_crypto::hkdf::derive_key32;
use zeroize::Zeroizing;

/// 32 バイトの用途別鍵。
pub type Key32 = Zeroizing<[u8; 32]>;

fn derive(ikm: &[u8], domain: &str, context: &[u8]) -> CoreResult<Key32> {
    Ok(derive_key32(None, ikm, domain, context)?)
}

/// メッセージ暗号鍵。
pub fn message_key(ikm: &[u8], context: &[u8]) -> CoreResult<Key32> {
    derive(ikm, labels::KDF_MESSAGE_KEY, context)
}

/// ヘッダー暗号鍵(§15.4: メッセージ鍵と分離する)。
pub fn header_key(ikm: &[u8], context: &[u8]) -> CoreResult<Key32> {
    derive(ikm, labels::KDF_HEADER_KEY, context)
}

/// 次ヘッダー暗号鍵(§15.4: セッション更新とともに更新する)。
pub fn next_header_key(ikm: &[u8], context: &[u8]) -> CoreResult<Key32> {
    derive(ikm, labels::KDF_NEXT_HEADER_KEY, context)
}

/// 添付ファイル暗号鍵(§21.1: ファイルごとに独立)。
pub fn attachment_key(ikm: &[u8], context: &[u8]) -> CoreResult<Key32> {
    derive(ikm, labels::KDF_ATTACHMENT_KEY, context)
}

/// データベース暗号鍵(§24.2)。
pub fn database_key(ikm: &[u8], context: &[u8]) -> CoreResult<Key32> {
    derive(ikm, labels::KDF_DATABASE_KEY, context)
}

/// バックアップ暗号鍵(§24.4)。
pub fn backup_key(ikm: &[u8], context: &[u8]) -> CoreResult<Key32> {
    derive(ikm, labels::KDF_BACKUP_KEY, context)
}

/// メールボックス認証鍵(§18.4)。
pub fn mailbox_auth_key(ikm: &[u8], context: &[u8]) -> CoreResult<Key32> {
    derive(ikm, labels::KDF_MAILBOX_AUTH_KEY, context)
}

/// ラチェットのルート鍵・チェーン鍵ペアを更新する。
/// (root, dh_output) -> (new_root, chain)
pub fn ratchet_root_and_chain(
    root: &[u8; 32],
    dh_output: &[u8],
    context: &[u8],
) -> CoreResult<(Key32, Key32)> {
    let new_root = derive_key32(Some(root), dh_output, labels::KDF_RATCHET_ROOT, context)?;
    let chain = derive_key32(Some(root), dh_output, labels::KDF_RATCHET_CHAIN, context)?;
    Ok((new_root, chain))
}

/// チェーン鍵を進めてメッセージ鍵素材を取り出す。
/// (chain) -> (next_chain, message_key_input)
pub fn ratchet_chain_step(chain: &[u8; 32], context: &[u8]) -> CoreResult<(Key32, Key32)> {
    // チェーンの前進とメッセージ鍵の導出は別ドメインで分離する。
    // こうしないと次チェーン鍵とメッセージ鍵が同一になってしまう。
    let next = derive_key32(None, chain, "kamelio-chain-step-v1", context)?;
    let mk = derive_key32(None, chain, labels::KDF_MESSAGE_KEY, context)?;
    Ok((next, mk))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_domains_separated() {
        let ikm = [9u8; 32];
        let ctx = b"session";
        let keys = [
            message_key(&ikm, ctx).unwrap(),
            header_key(&ikm, ctx).unwrap(),
            next_header_key(&ikm, ctx).unwrap(),
            attachment_key(&ikm, ctx).unwrap(),
            database_key(&ikm, ctx).unwrap(),
            backup_key(&ikm, ctx).unwrap(),
            mailbox_auth_key(&ikm, ctx).unwrap(),
        ];
        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                assert_ne!(keys[i], keys[j], "domains {i} and {j} collide");
            }
        }
    }

    #[test]
    fn ratchet_chain_steps_differ() {
        let chain = [3u8; 32];
        let (c1, m1) = ratchet_chain_step(&chain, b"").unwrap();
        let (c2, m2) = ratchet_chain_step(&c1, b"").unwrap();
        assert_ne!(c1, c2);
        assert_ne!(m1, m2);
        // チェーン鍵とメッセージ鍵は別ドメイン。
        assert_ne!(c1, m1);
    }
}
