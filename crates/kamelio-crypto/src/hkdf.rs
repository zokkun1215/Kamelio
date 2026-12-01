//! HKDF-SHA-256(RFC 5869、概要書 §12.1 / §12.3)。
//!
//! 用途別の鍵分離はドメインラベルを `info` に含めることで行う。
//! 同じ秘密値を異なる用途に直接使い回さないこと(§12.3)。

use crate::{CryptoError, CryptoResult};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// HKDF の最大出力長(255 * 32 バイト)。
pub const MAX_OKM_LEN: usize = 255 * 32;

/// HKDF-Extract。salt は `None` なら全ゼロ(RFC 5869 準拠)。
pub fn hkdf_extract(salt: Option<&[u8]>, ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let (mut prk, _) = Hkdf::<Sha256>::extract(salt, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    prk.zeroize();
    out
}

/// HKDF-Expand。`okm` の長さは 8160 バイトまで。
pub fn hkdf_expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> CryptoResult<()> {
    if okm.len() > MAX_OKM_LEN {
        return Err(CryptoError::HkdfLength);
    }
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError::InvalidLength)?;
    hk.expand(info, okm).map_err(|_| CryptoError::HkdfLength)
}

/// Extract + Expand の一発版。
pub fn hkdf(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], okm: &mut [u8]) -> CryptoResult<()> {
    if okm.len() > MAX_OKM_LEN {
        return Err(CryptoError::HkdfLength);
    }
    let (mut prk, hk) = Hkdf::<Sha256>::extract(salt, ikm);
    prk.zeroize();
    hk.expand(info, okm).map_err(|_| CryptoError::HkdfLength)
}

/// 32 バイトの用途別鍵を導出する(Zeroizing で返す)。
///
/// `domain` は鍵導出の用途を分離するドメインラベル(例: "kamelio-msg-key-v1")。
/// `context` はセッション ID やトランスクリプトハッシュなどの文脈情報。
pub fn derive_key32(
    salt: Option<&[u8]>,
    ikm: &[u8],
    domain: &str,
    context: &[u8],
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    // info = len(domain) || domain || context として、ドメイン文字列と文脈の
    // 境界を明確にする(連結のあいまいさを防ぐ)。
    let domain_len = u16::try_from(domain.len()).map_err(|_| CryptoError::InvalidLength)?;
    let mut info = Vec::with_capacity(2 + domain.len() + context.len());
    info.extend_from_slice(&domain_len.to_be_bytes());
    info.extend_from_slice(domain.as_bytes());
    info.extend_from_slice(context);

    let mut out = Zeroizing::new([0u8; 32]);
    hkdf(salt, ikm, &info, &mut out[..])?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 5869 Test Case 1 (SHA-256)
    #[test]
    fn rfc5869_case1() {
        let ikm = [0x0b; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9,
        ];

        let prk = hkdf_extract(Some(&salt), &ikm);
        let expected_prk: [u8; 32] = [
            0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4,
            0x7b, 0xba, 0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec,
            0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5,
        ];
        assert_eq!(*prk, expected_prk);

        let mut okm = [0u8; 42];
        hkdf_expand(&*prk, &info, &mut okm).unwrap();
        let expected_okm: [u8; 42] = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0,
            0x36, 0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0,
            0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87,
            0x18, 0x58, 0x65,
        ];
        assert_eq!(okm, expected_okm);
    }

    #[test]
    fn domain_separation_differs() {
        let ikm = [7u8; 32];
        let a = derive_key32(None, &ikm, "kamelio-msg-key-v1", b"ctx").unwrap();
        let b = derive_key32(None, &ikm, "kamelio-header-key-v1", b"ctx").unwrap();
        assert_ne!(*a, *b);
    }

    #[test]
    fn context_ambiguity_is_separated() {
        // ドメイン長を前置しているので、("ab","c") と ("a","bc") が衝突しない。
        let ikm = [7u8; 32];
        let a = derive_key32(None, &ikm, "ab", b"c").unwrap();
        let b = derive_key32(None, &ikm, "a", b"bc").unwrap();
        assert_ne!(*a, *b);
    }
}
