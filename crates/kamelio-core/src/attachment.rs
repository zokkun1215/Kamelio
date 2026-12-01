//! 添付ファイル暗号化(概要書 §21)。
//!
//! - ファイルごとに独立したランダム鍵(§21.1)
//! - Camellia-256/GCM、チャンク単位で認証
//! - 鍵はファイルごとに一意なので、ノンスはチャンク番号のカウンタでよい
//!   ((鍵, ノンス) 対の一意性は鍵の一意性に由来する、§12.4)
//! - チャンク index・総数・最終フラグを AAD に束縛し、並べ替え・切り詰めを防ぐ
//! - ファイル全体の整合性は平文ハッシュで検証する
//!
//! 復号鍵は E2EE メッセージ内で共有し、ノードは鍵を保持しない(§21.2)。

use crate::error::{CoreError, CoreResult};
use kamelio_crypto::aead::{self, AeadKey};
use kamelio_crypto::hash::sha256;
use zeroize::Zeroizing;

/// チャンクサイズ。64 KiB。
pub const CHUNK_SIZE: usize = 64 * 1024;
/// 暗号文 blob の最大サイズ(1 GiB)。メモリ枯渇対策。
pub const MAX_ATTACHMENT_LEN: usize = 1024 * 1024 * 1024;

const MAGIC: &[u8; 8] = b"KMLATT01";

/// ファイルごとの独立した暗号鍵。
pub struct AttachmentKey;

impl AttachmentKey {
    pub fn generate() -> AeadKey {
        Zeroizing::new(kamelio_crypto::rng::random_bytes())
    }
}

/// 添付のメタ情報。E2EE メッセージ内で共有する(§21.2)。
pub struct AttachmentManifest {
    pub key: AeadKey,
    /// 平文全体の SHA-256。全体整合性の検証用(§21.1)。
    pub plaintext_hash: [u8; 32],
    pub plaintext_len: u64,
    pub chunk_count: u32,
}

fn nonce_for(index: u32) -> aead::Nonce {
    // 鍵はファイルごとに一意なので、カウンタノンスで (鍵,ノンス) は一意。
    let mut n = [0u8; aead::NONCE_LEN];
    n[..4].copy_from_slice(&index.to_be_bytes());
    n
}

fn aad_for(index: u32, total: u32, is_final: bool) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[..8].copy_from_slice(b"KMLATTK1");
    aad[8..16].copy_from_slice(&(index as u64).to_be_bytes());
    aad[16..24].copy_from_slice(&(total as u64).to_be_bytes());
    aad[24] = is_final as u8;
    aad
}

/// 平文をチャンク暗号化し、(blob, manifest) を返す。
///
/// blob 形式:
/// ```text
/// magic(8) || chunk_count u32be || [chunk_len u32be || chunk_ct]*
/// ```
pub fn encrypt_attachment(plaintext: &[u8]) -> CoreResult<(Vec<u8>, AttachmentManifest)> {
    if plaintext.len() > MAX_ATTACHMENT_LEN {
        return Err(CoreError::MalformedObject("attachment too large"));
    }
    let key = AttachmentKey::generate();
    let plaintext_hash = sha256(plaintext);

    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![b""]
    } else {
        plaintext.chunks(CHUNK_SIZE).collect()
    };
    let total = chunks.len() as u32;

    let mut blob = Vec::with_capacity(plaintext.len() + 64 + total as usize * 20);
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&total.to_be_bytes());
    for (i, chunk) in chunks.iter().enumerate() {
        let index = i as u32;
        let is_final = i == chunks.len() - 1;
        let ct = aead::encrypt(&key, &nonce_for(index), &aad_for(index, total, is_final), chunk)?;
        blob.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        blob.extend_from_slice(&ct);
    }

    Ok((
        blob,
        AttachmentManifest {
            key,
            plaintext_hash,
            plaintext_len: plaintext.len() as u64,
            chunk_count: total,
        },
    ))
}

/// blob を復号し、チャンク認証と全体ハッシュを検証する。
pub fn decrypt_attachment(blob: &[u8], manifest: &AttachmentManifest) -> CoreResult<Zeroizing<Vec<u8>>> {
    if blob.len() < 12 || &blob[..8] != MAGIC {
        return Err(CoreError::VaultFormat);
    }
    let total = u32::from_be_bytes([blob[8], blob[9], blob[10], blob[11]]);
    if total != manifest.chunk_count {
        return Err(CoreError::MalformedObject("chunk count mismatch"));
    }
    // manifest は送信者(未信頼の相手)由来。宣言長をそのまま確保に使うと
    // 容量オーバーフローのパニックや巨大確保によるアボートになるため、
    // 上限と blob の実長で先に検査する。平文長は暗号文長を超えない。
    // 32bit ターゲットでも溢れないよう、上限計算は checked で行う。
    let max_blob = (total as usize)
        .checked_mul(20)
        .and_then(|t| t.checked_add(MAX_ATTACHMENT_LEN + 64))
        .ok_or(CoreError::MalformedObject("attachment too large"))?;
    if blob.len() > max_blob {
        return Err(CoreError::MalformedObject("attachment too large"));
    }
    let declared_len = usize::try_from(manifest.plaintext_len)
        .map_err(|_| CoreError::MalformedObject("attachment too large"))?;
    if declared_len > MAX_ATTACHMENT_LEN || declared_len > blob.len() {
        return Err(CoreError::MalformedObject("length mismatch"));
    }
    if total == 0 {
        // 暗号化側は空の平文でも 1 チャンク作る。0 チャンクは形式不正。
        return Err(CoreError::MalformedObject("empty chunk table"));
    }
    let expected_chunks = declared_len.div_ceil(CHUNK_SIZE).max(1);
    if total as usize != expected_chunks {
        return Err(CoreError::MalformedObject("chunk count mismatch"));
    }
    let mut pos = 12;
    let mut out = Zeroizing::new(Vec::with_capacity(declared_len));
    for index in 0..total {
        if pos + 4 > blob.len() {
            return Err(CoreError::MalformedObject("truncated chunk table"));
        }
        let len = u32::from_be_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]]) as usize;
        pos += 4;
        if len == 0 || len > CHUNK_SIZE + 16 + 64 || pos + len > blob.len() {
            return Err(CoreError::MalformedObject("bad chunk"));
        }
        let ct = &blob[pos..pos + len];
        pos += len;
        let is_final = index == total - 1;
        let chunk = Zeroizing::new(
            aead::decrypt(
                &manifest.key,
                &nonce_for(index),
                &aad_for(index, total, is_final),
                ct,
            )
            .map_err(|_| CoreError::VaultAuth)?,
        );
        if chunk.len() > CHUNK_SIZE {
            return Err(CoreError::MalformedObject("oversized chunk"));
        }
        // 宣言長を超える平文は拒否する(確保済み容量を超えた再確保で
        // 平文のコピーが解放済みヒープに残るのも防ぐ)。
        if out.len() + chunk.len() > declared_len {
            return Err(CoreError::MalformedObject("length mismatch"));
        }
        out.extend_from_slice(&chunk);
    }
    if pos != blob.len() {
        // 末尾のごみは切り詰め攻撃の兆候になりうるので拒否。
        return Err(CoreError::MalformedObject("trailing bytes"));
    }
    if out.len() as u64 != manifest.plaintext_len {
        return Err(CoreError::MalformedObject("length mismatch"));
    }
    // ファイル全体の整合性検証(§21.1)。
    if sha256(&out) != manifest.plaintext_hash {
        return Err(CoreError::VaultAuth);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clone_manifest(m: &AttachmentManifest) -> AttachmentManifest {
        AttachmentManifest {
            key: m.key.clone(),
            plaintext_hash: m.plaintext_hash,
            plaintext_len: m.plaintext_len,
            chunk_count: m.chunk_count,
        }
    }

    #[test]
    fn hostile_manifest_length_rejected_without_panic() {
        // 送信者が manifest の平文長を巨大値にしても、確保前に拒否される
        // (以前は with_capacity が容量オーバーフローでパニック/アボートした)。
        let (blob, m) = encrypt_attachment(b"payload").unwrap();
        for evil_len in [u64::MAX, u64::MAX / 2, 1 << 40, blob.len() as u64 + 1] {
            let mut evil = clone_manifest(&m);
            evil.plaintext_len = evil_len;
            assert!(decrypt_attachment(&blob, &evil).is_err(), "len {evil_len}");
        }
    }

    #[test]
    fn understated_manifest_length_rejected() {
        let (blob, m) = encrypt_attachment(&vec![5u8; CHUNK_SIZE + 10]).unwrap();
        let mut evil = clone_manifest(&m);
        evil.plaintext_len = 3;
        assert!(decrypt_attachment(&blob, &evil).is_err());
    }

    #[test]
    fn zero_chunk_table_rejected() {
        let (_, m) = encrypt_attachment(b"").unwrap();
        let mut evil = clone_manifest(&m);
        evil.chunk_count = 0;
        let mut blob = MAGIC.to_vec();
        blob.extend_from_slice(&0u32.to_be_bytes());
        assert!(decrypt_attachment(&blob, &evil).is_err());
    }

    #[test]
    fn roundtrip_single_chunk() {
        let (blob, m) = encrypt_attachment(b"hello attachment").unwrap();
        let pt = decrypt_attachment(&blob, &m).unwrap();
        assert_eq!(&pt[..], b"hello attachment");
    }

    #[test]
    fn roundtrip_multi_chunk() {
        let data: Vec<u8> = (0..CHUNK_SIZE * 3 + 123).map(|i| (i % 251) as u8).collect();
        let (blob, m) = encrypt_attachment(&data).unwrap();
        assert_eq!(m.chunk_count, 4);
        let pt = decrypt_attachment(&blob, &m).unwrap();
        assert_eq!(&pt[..], &data[..]);
    }

    #[test]
    fn empty_file() {
        let (blob, m) = encrypt_attachment(b"").unwrap();
        assert_eq!(&decrypt_attachment(&blob, &m).unwrap()[..], b"");
    }

    #[test]
    fn tampered_chunk_rejected() {
        let (mut blob, m) = encrypt_attachment(b"important data here!").unwrap();
        let pos = blob.len() - 3;
        blob[pos] ^= 1;
        assert!(decrypt_attachment(&blob, &m).is_err());
    }

    #[test]
    fn truncation_rejected() {
        let data = vec![7u8; CHUNK_SIZE * 2];
        let (blob, m) = encrypt_attachment(&data).unwrap();
        // 末尾チャンクを削る。チャンクテーブルが壊れて検出される。
        let truncated = &blob[..blob.len() - 100];
        assert!(decrypt_attachment(truncated, &m).is_err());
    }

    #[test]
    fn wrong_key_rejected() {
        let (blob, mut m) = encrypt_attachment(b"secret").unwrap();
        m.key = AttachmentKey::generate();
        assert!(decrypt_attachment(&blob, &m).is_err());
    }

    #[test]
    fn hash_mismatch_rejected() {
        // マニフェストのハッシュが平文と合わない場合は拒否(§21.1 全体整合性)。
        let (blob, mut m) = encrypt_attachment(b"data").unwrap();
        m.plaintext_hash[0] ^= 1;
        assert!(decrypt_attachment(&blob, &m).is_err());
    }

    #[test]
    fn each_file_unique_key() {
        let (_b1, m1) = encrypt_attachment(b"same content").unwrap();
        let (_b2, m2) = encrypt_attachment(b"same content").unwrap();
        // 同一内容でも鍵が独立(§21.1)。
        assert_ne!(m1.key, m2.key);
    }
}
