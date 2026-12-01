//! 検証コード(概要書 §14、安全性の目視照合)。
//!
//! 双方の端末公開鍵・アカウント情報・ペアリング用 nonce を含む
//! トランスクリプトから検証コードを導出し、目視で照合する。
//!
//! 中間者攻撃を行った場合、攻撃者は両側で異なる鍵を見せる必要があり、
//! 検証コードが一致しなくなる。コードは 12 組 × 5 桁の数字(60 桁)で、
//! 偶発的一致の確率は 10^-60 と実用上無視できる。

use crate::keys::AccountId;
use kamelio_crypto::hkdf::hkdf;
use zeroize::Zeroizing;

/// 検証コードの桁数。
pub const CODE_DIGITS: usize = 60;
/// 1 グループの桁数。
pub const GROUP_DIGITS: usize = 5;

/// 検証コードを導出する。
///
/// 入力は双方で同一にするため、アカウント ID の小さい方を先に並べる。
/// `nonce` はペアリング手続きで使い捨てにする乱数。
/// 返り値は 5 桁 × 12 組をスペース区切りにした文字列。
pub fn verification_code(
    account_a: &AccountId,
    device_key_a: &[u8],
    account_b: &AccountId,
    device_key_b: &[u8],
    nonce: &[u8],
) -> String {
    let mut ikm = Vec::with_capacity(64 + device_key_a.len() + device_key_b.len());
    let (first, second) = if (account_a, device_key_a) < (account_b, device_key_b) {
        ((account_a, device_key_a), (account_b, device_key_b))
    } else {
        ((account_b, device_key_b), (account_a, device_key_a))
    };
    ikm.extend_from_slice(first.0);
    ikm.extend_from_slice(&(first.1.len() as u32).to_be_bytes());
    ikm.extend_from_slice(first.1);
    ikm.extend_from_slice(second.0);
    ikm.extend_from_slice(&(second.1.len() as u32).to_be_bytes());
    ikm.extend_from_slice(second.1);

    let mut salt = Vec::with_capacity(nonce.len() + 24);
    salt.extend_from_slice(b"kamelio-verify-v1");
    salt.extend_from_slice(nonce);

    // 12 組 × 5 桁 = 60 桁。各 4 バイトから 5 桁(0..=99999)を作る。
    let mut okm = Zeroizing::new([0u8; 48]);
    hkdf(Some(&salt), &ikm, b"verification-code", &mut okm[..]).expect("48-byte output is valid");

    let mut groups = Vec::with_capacity(12);
    for chunk in okm.chunks(4) {
        let n = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) % 100_000;
        groups.push(format!("{n:05}"));
    }
    groups.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_for_both_parties() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let ka = b"device-key-a";
        let kb = b"device-key-b";
        let nonce = [9u8; 16];
        // どちら側から計算しても同じコードになる(目視照合の前提)。
        assert_eq!(
            verification_code(&a, ka, &b, kb, &nonce),
            verification_code(&b, kb, &a, ka, &nonce)
        );
    }

    #[test]
    fn format_is_12_groups_of_5() {
        let code = verification_code(&[1u8; 32], b"x", &[2u8; 32], b"y", &[0u8; 8]);
        let groups: Vec<&str> = code.split(' ').collect();
        assert_eq!(groups.len(), 12);
        for g in groups {
            assert_eq!(g.len(), 5);
            assert!(g.chars().all(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn mitm_changes_code() {
        // 中間者は両側で異なる鍵を見せる必要がある → コードが一致しない。
        let a = [1u8; 32];
        let b = [2u8; 32];
        let nonce = [9u8; 16];
        let honest = verification_code(&a, b"key-a", &b, b"key-b", &nonce);
        // a 側は正しい鍵、b 側は攻撃者の鍵を見ている状況。
        let attacked = verification_code(&a, b"key-a", &b, b"evil-key", &nonce);
        assert_ne!(honest, attacked);
    }

    #[test]
    fn nonce_changes_code() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        // ペアリングごとに nonce を変えるのでコードも変わる(リプレイ防止)。
        assert_ne!(
            verification_code(&a, b"ka", &b, b"kb", b"nonce-1"),
            verification_code(&a, b"ka", &b, b"kb", b"nonce-2")
        );
    }

    #[test]
    fn same_account_two_devices_symmetric() {
        let a = [1u8; 32];
        let nonce = [5u8; 16];
        assert_eq!(
            verification_code(&a, b"device-key-1", &a, b"device-key-2", &nonce),
            verification_code(&a, b"device-key-2", &a, b"device-key-1", &nonce)
        );
    }
}
