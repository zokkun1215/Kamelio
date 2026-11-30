//! kamelio-crypto — kamelio の暗号プリミティブ層。
//!
//! 概要書 v2.0 §12 の暗号スイート v1 に対応する。
//!
//! - 共通鍵暗号: Camellia-256/GCM(AEAD、ノンス 96 bit、認証タグ 128 bit)
//! - 古典鍵交換: X25519
//! - 耐量子 KEM: ML-KEM-1024(FIPS 203)
//! - 古典署名: Ed25519
//! - 耐量子署名: ML-DSA-65(FIPS 204、パラメータセットは採用候補)
//! - ハッシュ: SHA-256 / 鍵導出: HKDF-SHA-256 / MAC: HMAC-SHA-256
//! - パスワード KDF: Argon2id
//!
//! 独自の暗号アルゴリズムは実装しない。Camellia-256/GCM は、NCC Group の監査を
//! 受けた `aes-gcm` クレートの公開ジェネリック型 `AesGcm<C, N, T>` を Camellia に
//!  instantiate したものであり、GCM モードの処理は監査済みのコードパスをそのまま
//! 通る。ブロック暗号 Camellia 自体は RFC 3713 のテストベクトルで検証する
//! (docs/adr/0001-crypto-backend.md 参照)。

pub mod aead;
pub mod eddsa;
pub mod hash;
pub mod hkdf;
pub mod mac;
pub mod mlkem;
pub mod mldsa;
pub mod password;
pub mod rng;
pub mod x25519;

use core::fmt;

/// 暗号プリミティブ層のエラー。
///
/// 認証失敗と鍵の不正を意図的に区別しない箇所がある(復号失敗の理由を攻撃者に
/// 教えないため)。詳細な失敗原因はプロトコル層で扱う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// AEAD 暗号化に失敗した(サイズ上限超過など)。
    AeadEncrypt,
    /// AEAD 復号・認証に失敗した。改ざんまたは鍵不一致。
    AeadDecrypt,
    /// 鍵・ノンス・入力の長さが不正。
    InvalidLength,
    /// 公開鍵のデコードに失敗した。
    InvalidPublicKey,
    /// 署名の検証に失敗した。
    InvalidSignature,
    /// 署名対象のデコードに失敗した。
    InvalidSignatureEncoding,
    /// KEM のデカプセル化に失敗した。
    KemDecapsulate,
    /// KEM 鍵のデコードに失敗した。
    InvalidKemKey,
    /// HKDF の出力長が上限を超えた。
    HkdfLength,
    /// パスワード KDF が失敗した。
    PasswordKdf,
    /// 署名生成に失敗した。
    Sign,
    /// 共有秘密が非 contributory(全ゼロ等)であり、小位数点・傍受を示唆する。
    NonContributorySecret,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            CryptoError::AeadEncrypt => "AEAD encryption failed",
            CryptoError::AeadDecrypt => "AEAD decryption or authentication failed",
            CryptoError::InvalidLength => "invalid length",
            CryptoError::InvalidPublicKey => "invalid public key",
            CryptoError::InvalidSignature => "invalid signature",
            CryptoError::InvalidSignatureEncoding => "invalid signature encoding",
            CryptoError::KemDecapsulate => "KEM decapsulation failed",
            CryptoError::InvalidKemKey => "invalid KEM key encoding",
            CryptoError::HkdfLength => "HKDF output length too large",
            CryptoError::PasswordKdf => "password KDF failed",
            CryptoError::Sign => "signing failed",
            CryptoError::NonContributorySecret => "non-contributory shared secret",
        };
        f.write_str(s)
    }
}

impl std::error::Error for CryptoError {}

/// `()` ではなく CryptoError を返す処理の結果型。
pub type CryptoResult<T> = Result<T, CryptoError>;
