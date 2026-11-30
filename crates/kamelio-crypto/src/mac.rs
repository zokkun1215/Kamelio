//! HMAC-SHA-256(RFC 2104、概要書 §12.1)。

use cipher::KeyInit;
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// HMAC-SHA-256 の出力長(バイト)。
pub const HMAC_LEN: usize = 32;

type HmacSha256 = Hmac<Sha256>;

/// HMAC-SHA-256 の一発計算。
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; HMAC_LEN] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut r = [0u8; HMAC_LEN];
    r.copy_from_slice(&out);
    r
}

/// HMAC-SHA-256 の検証(定数時間比較)。
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected: &[u8; HMAC_LEN]) -> bool {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.verify_slice(expected).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4231 Test Case 1
    #[test]
    fn rfc4231_case1() {
        let key = [0x0b; 20];
        let data = b"Hi There";
        let mac = hmac_sha256(&key, data);
        assert_eq!(
            mac,
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce,
                0xaf, 0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
                0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7
            ]
        );
        assert!(verify_hmac_sha256(&key, data, &mac));
    }

    #[test]
    fn tampering_is_detected() {
        let key = [1u8; 32];
        let mac = hmac_sha256(&key, b"data");
        let mut bad = mac;
        bad[0] ^= 1;
        assert!(!verify_hmac_sha256(&key, b"data", &bad));
        assert!(!verify_hmac_sha256(&key, b"data2", &mac));
    }
}
