//! Camellia-256/GCM(AEAD)。概要書 §12.1 / §12.4。
//!
//! - 鍵 256 bit、ノンス 96 bit、認証タグ 128 bit。
//! - 暗号文フォーマットは `ciphertext || tag`(タグは末尾 16 バイト)。
//! - **同一鍵でのノンス再利用は絶対禁止**(§12.4)。このモジュールの呼び出し側は
//!   メッセージごとに独立した鍵を導出する設計(Triple Ratchet のメッセージ鍵)を
//!   前提とする。`encrypt` はノンスを引数に取るが、同一 (鍵, ノンス) 対の再利用を
//!   防ぐ責任は呼び出し側にある。
//!
//! 実装は `aes-gcm` クレートの公開ジェネリック `AesGcm<Camellia256, U12, U16>`。
//! GCM モードのコードパスは NCC Group 監査済みの AES-GCM と同一であり、差分は
//! ブロック暗号の差し替えのみ。Camellia ブロック暗号は RFC 3713 ベクトルで
//! 検証する。

use crate::{CryptoError, CryptoResult};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{AesGcm, KeyInit};
use camellia::Camellia256;
use cipher::consts::{U12, U16};
use zeroize::Zeroizing;

/// Camellia-256/GCM の鍵長(バイト)。
pub const KEY_LEN: usize = 32;
/// ノンス長(バイト)。96 bit(§12.4)。
pub const NONCE_LEN: usize = 12;
/// 認証タグ長(バイト)。128 bit(§12.4)。
pub const TAG_LEN: usize = 16;

/// Camellia-256/GCM。`aes-gcm` クレートのジェネリック型の instantiate。
pub type Camellia256Gcm = AesGcm<Camellia256, U12, U16>;

/// 32 バイトの AEAD 鍵。Drop 時にゼロ化される。
pub type AeadKey = Zeroizing<[u8; KEY_LEN]>;

/// 96 bit ノンス。
pub type Nonce = [u8; NONCE_LEN];

/// ランダムな AEAD 鍵を生成する。
pub fn generate_key() -> AeadKey {
    Zeroizing::new(crate::rng::random_bytes())
}

fn cipher_for(key: &[u8; KEY_LEN]) -> Camellia256Gcm {
    Camellia256Gcm::new_from_slice(key).expect("key length is fixed to 32 bytes")
}

fn nonce_ref(nonce: &Nonce) -> &aes_gcm::Nonce<U12> {
    nonce
        .as_slice()
        .try_into()
        .expect("nonce length is fixed to 12 bytes")
}

/// Camellia-256/GCM で暗号化する。出力は `ciphertext || tag`。
///
/// `aad` は暗号化されないが認証される。トランスクリプト束縛(§15.5)や
/// ヘッダー情報の認証に使う。
pub fn encrypt(
    key: &[u8; KEY_LEN],
    nonce: &Nonce,
    aad: &[u8],
    plaintext: &[u8],
) -> CryptoResult<Vec<u8>> {
    let cipher = cipher_for(key);
    cipher
        .encrypt(
            nonce_ref(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadEncrypt)
}

/// Camellia-256/GCM で復号する。入力は `ciphertext || tag`。
///
/// 認証に失敗した場合は平文を一切返さず `CryptoError::AeadDecrypt` を返す(§15.5)。
pub fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &Nonce,
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> CryptoResult<Vec<u8>> {
    if ciphertext_and_tag.len() < TAG_LEN {
        return Err(CryptoError::AeadDecrypt);
    }
    let cipher = cipher_for(key);
    cipher
        .decrypt(
            nonce_ref(nonce),
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadDecrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (AeadKey, Nonce) {
        (generate_key(), crate::rng::random_bytes())
    }

    #[test]
    fn roundtrip() {
        let (key, nonce) = sample();
        let ct = encrypt(&key, &nonce, b"aad", b"hello kamelio").unwrap();
        assert_ne!(&ct[..], b"hello kamelio");
        assert_eq!(ct.len(), b"hello kamelio".len() + TAG_LEN);
        let pt = decrypt(&key, &nonce, b"aad", &ct).unwrap();
        assert_eq!(pt, b"hello kamelio");
    }

    #[test]
    fn empty_plaintext_roundtrip() {
        let (key, nonce) = sample();
        let ct = encrypt(&key, &nonce, b"", b"").unwrap();
        assert_eq!(ct.len(), TAG_LEN);
        assert_eq!(decrypt(&key, &nonce, b"", &ct).unwrap(), b"");
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let (key, nonce) = sample();
        let mut ct = encrypt(&key, &nonce, b"aad", b"message").unwrap();
        ct[0] ^= 1;
        assert_eq!(
            decrypt(&key, &nonce, b"aad", &ct),
            Err(CryptoError::AeadDecrypt)
        );
    }

    #[test]
    fn tampered_tag_rejected() {
        let (key, nonce) = sample();
        let mut ct = encrypt(&key, &nonce, b"aad", b"message").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 1;
        assert_eq!(
            decrypt(&key, &nonce, b"aad", &ct),
            Err(CryptoError::AeadDecrypt)
        );
    }

    #[test]
    fn wrong_aad_rejected() {
        let (key, nonce) = sample();
        let ct = encrypt(&key, &nonce, b"aad", b"message").unwrap();
        assert_eq!(
            decrypt(&key, &nonce, b"different", &ct),
            Err(CryptoError::AeadDecrypt)
        );
    }

    #[test]
    fn wrong_key_rejected() {
        let (key, nonce) = sample();
        let key2 = generate_key();
        let ct = encrypt(&key, &nonce, b"", b"message").unwrap();
        assert_eq!(
            decrypt(&key2, &nonce, b"", &ct),
            Err(CryptoError::AeadDecrypt)
        );
    }

    #[test]
    fn truncated_input_rejected() {
        let (key, nonce) = sample();
        assert_eq!(
            decrypt(&key, &nonce, b"", &[0u8; TAG_LEN - 1]),
            Err(CryptoError::AeadDecrypt)
        );
    }

    /// RFC 3713 Appendix: Camellia-256 テストベクトル。
    /// ブロック暗号単体(ECB 1 ブロック)の正しさを検証する。
    /// GCM モードは監査済みコードパスなので、これで合成としての
    /// Camellia-256/GCM の正当性を担保する。
    #[test]
    fn rfc3713_camellia256_block_vector() {
        // RFC 3713: key = 0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff
        let key: [u8; 32] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76,
            0x54, 0x32, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        // plaintext = 0123456789abcdeffedcba9876543210
        let plaintext: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76,
            0x54, 0x32, 0x10,
        ];
        // RFC 3713 Appendix A: Camellia-256 の ciphertext は
        // 9acc237dff16d76c20ef7c919e3a7509。
        // (b4993401... は Camellia-192 のベクトルなので混同しないこと)
        let expected: [u8; 16] = [
            0x9a, 0xcc, 0x23, 0x7d, 0xff, 0x16, 0xd7, 0x6c, 0x20, 0xef, 0x7c, 0x91, 0x9e,
            0x3a, 0x75, 0x09,
        ];

        use cipher::BlockCipherEncrypt;
        let cipher = Camellia256::new_from_slice(&key).unwrap();
        let mut block = cipher::array::Array::<u8, U16>::try_from(&plaintext[..])
            .unwrap()
            .clone();
        cipher.encrypt_block(&mut block);
        assert_eq!(block.as_slice(), &expected);
    }
}
