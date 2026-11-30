//! リカバリーフレーズ(概要書 §13.6)。
//!
//! CSPRNG で生成した 256 bit のエントロピーを BIP-39 形式(24 語)で
//! エンコードする。人間が決めたパスワードをルート鍵にしないため、
//! エントロピーは必ず CSPRNG から生成する。
//!
//! フレーズから RK と RK_next を復元できるようにするため、エントロピーから
//! HKDF-SHA-256 で各シードをドメイン分離して導出する。
//!
//! なお BIP-39 本来の PBKDF2 シード拡張は使わない。あれはパスフレーズ追加を
//! 前提とした鍵延伸であり、kamelio ではエントロピーそのものが秘密なので、
//! HKDF で直接導出する方が設計として明確である。ワードリストと
//! チェックサム方式は BIP-39 に倣う(相互運用のためではなく実績のため)。

use crate::error::{CoreError, CoreResult};
use crate::labels;
use kamelio_crypto::hkdf::derive_key32;
use kamelio_crypto::hash::sha256;
use zeroize::Zeroizing;

/// エントロピー長(バイト)。256 bit。
pub const ENTROPY_LEN: usize = 32;
/// フレーズの単語数。256 bit + 8 bit チェックサム = 264 bit = 24 × 11 bit。
pub const WORD_COUNT: usize = 24;

const WORDLIST: &str = include_str!("../assets/bip39-english.txt");

fn words() -> Vec<&'static str> {
    WORDLIST.lines().collect()
}

/// リカバリーフレーズ(24 語)。
#[derive(Clone)]
pub struct RecoveryPhrase {
    phrase: String,
}

impl RecoveryPhrase {
    /// CSPRNG で新しいエントロピーを生成し、フレーズを作る。
    pub fn generate() -> (Self, Zeroizing<[u8; ENTROPY_LEN]>) {
        let entropy = Zeroizing::new(kamelio_crypto::rng::random_bytes());
        let phrase = encode_entropy(&entropy);
        (
            RecoveryPhrase {
                phrase: phrase.clone(),
            },
            entropy,
        )
    }

    /// フレーズ文字列を返す。表示は利用者の明示操作時のみとすること。
    pub fn as_str(&self) -> &str {
        &self.phrase
    }

    /// フレーズを検証してエントロピーを復元する。
    /// チェックサム不一致・未知の語・語数不正は拒否する。
    pub fn to_entropy(&self) -> CoreResult<Zeroizing<[u8; ENTROPY_LEN]>> {
        decode_entropy(&self.phrase)
    }

    /// 文字列からパースする(検証は `to_entropy` で行う)。
    pub fn parse(input: &str) -> Self {
        RecoveryPhrase {
            phrase: input.trim().to_string(),
        }
    }
}

/// エントロピーを 24 語にエンコードする(BIP-39 方式)。
fn encode_entropy(entropy: &[u8; ENTROPY_LEN]) -> String {
    let wordlist = words();
    debug_assert_eq!(wordlist.len(), 2048);

    // チェックサム: SHA-256 の先頭 8 bit(256/32)。
    let hash = sha256(entropy);
    let checksum = hash[0];

    // 264 bit を 11 bit ずつ 24 語に分割する。
    let mut bits = String::with_capacity(264);
    for b in entropy.iter() {
        bits.push_str(&format!("{b:08b}"));
    }
    bits.push_str(&format!("{checksum:08b}"));

    let mut out = Vec::with_capacity(WORD_COUNT);
    for i in 0..WORD_COUNT {
        let chunk = &bits[i * 11..(i + 1) * 11];
        let idx = usize::from_str_radix(chunk, 2).expect("11-bit chunk is valid binary");
        out.push(wordlist[idx]);
    }
    out.join(" ")
}

/// 24 語をエントロピーにデコードし、チェックサムを検証する。
fn decode_entropy(phrase: &str) -> CoreResult<Zeroizing<[u8; ENTROPY_LEN]>> {
    let wordlist = words();
    let parts: Vec<&str> = phrase.split_whitespace().collect();
    if parts.len() != WORD_COUNT {
        return Err(CoreError::InvalidRecoveryPhrase);
    }

    let mut bits = String::with_capacity(264);
    for w in &parts {
        let idx = wordlist
            .iter()
            .position(|x| x == w)
            .ok_or(CoreError::InvalidRecoveryPhrase)?;
        bits.push_str(&format!("{idx:011b}"));
    }

    let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
    for i in 0..ENTROPY_LEN {
        entropy[i] = u8::from_str_radix(&bits[i * 8..(i + 1) * 8], 2)
            .map_err(|_| CoreError::InvalidRecoveryPhrase)?;
    }
    let checksum = u8::from_str_radix(&bits[256..264], 2)
        .map_err(|_| CoreError::InvalidRecoveryPhrase)?;

    let hash = sha256(&entropy[..]);
    if hash[0] != checksum {
        return Err(CoreError::InvalidRecoveryPhrase);
    }
    Ok(entropy)
}

/// リカバリーエントロピーから導出されるシード一式。
///
/// ルート鍵と次期ルート鍵は同じエントロピーからドメイン分離で導出する(§13.6)。
pub struct RecoverySeeds {
    /// 現行ルート鍵の Ed25519 シード。
    pub rk_ed: Zeroizing<[u8; 32]>,
    /// 現行ルート鍵の ML-DSA シード。
    pub rk_pq: Zeroizing<[u8; 32]>,
    /// 次期ルート鍵の Ed25519 シード。
    pub rk_next_ed: Zeroizing<[u8; 32]>,
    /// 次期ルート鍵の ML-DSA シード。
    pub rk_next_pq: Zeroizing<[u8; 32]>,
}

/// エントロピーからルート鍵・次期ルート鍵のシードを導出する。
pub fn derive_root_seeds(entropy: &[u8; ENTROPY_LEN]) -> CoreResult<RecoverySeeds> {
    Ok(RecoverySeeds {
        rk_ed: derive_key32(None, entropy, labels::KDF_RECOVERY_ROOT, b"rk-ed")?,
        rk_pq: derive_key32(None, entropy, labels::KDF_RECOVERY_ROOT, b"rk-pq")?,
        rk_next_ed: derive_key32(None, entropy, labels::KDF_RECOVERY_ROOT, b"rk-next-ed")?,
        rk_next_pq: derive_key32(None, entropy, labels::KDF_RECOVERY_ROOT, b"rk-next-pq")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrase_roundtrip() {
        let (phrase, entropy) = RecoveryPhrase::generate();
        let restored = phrase.to_entropy().unwrap();
        assert_eq!(*entropy, *restored);
    }

    #[test]
    fn word_count_is_24() {
        let (phrase, _) = RecoveryPhrase::generate();
        assert_eq!(phrase.as_str().split_whitespace().count(), WORD_COUNT);
    }

    #[test]
    fn parse_and_restore() {
        let (phrase, entropy) = RecoveryPhrase::generate();
        let parsed = RecoveryPhrase::parse(phrase.as_str());
        assert_eq!(*parsed.to_entropy().unwrap(), *entropy);
    }

    #[test]
    fn wrong_word_rejected() {
        let (phrase, _) = RecoveryPhrase::generate();
        let mut parts: Vec<&str> = phrase.as_str().split_whitespace().collect();
        // 先頭語を別の語に差し替える(チェックサムは変わらないので検出されるはず)。
        parts[0] = if parts[0] == "abandon" { "ability" } else { "abandon" };
        let bad = RecoveryPhrase::parse(&parts.join(" "));
        assert!(bad.to_entropy().is_err());
    }

    #[test]
    fn unknown_word_rejected() {
        let bad = RecoveryPhrase::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword",
        );
        assert!(bad.to_entropy().is_err());
    }

    #[test]
    fn wrong_count_rejected() {
        let bad = RecoveryPhrase::parse("abandon abandon abandon");
        assert!(bad.to_entropy().is_err());
    }

    #[test]
    fn seeds_are_separated() {
        let entropy = [5u8; ENTROPY_LEN];
        let seeds = derive_root_seeds(&entropy).unwrap();
        assert_ne!(*seeds.rk_ed, *seeds.rk_pq);
        assert_ne!(*seeds.rk_ed, *seeds.rk_next_ed);
        assert_ne!(*seeds.rk_pq, *seeds.rk_next_pq);
    }

    #[test]
    fn deterministic_derivation() {
        // 同じフレーズからは常に同じルート鍵が復元される(§13.6 の要件)。
        let (phrase, _) = RecoveryPhrase::generate();
        let e1 = phrase.to_entropy().unwrap();
        let e2 = phrase.to_entropy().unwrap();
        let s1 = derive_root_seeds(&e1).unwrap();
        let s2 = derive_root_seeds(&e2).unwrap();
        assert_eq!(*s1.rk_ed, *s2.rk_ed);
        assert_eq!(*s1.rk_next_pq, *s2.rk_next_pq);
    }
}
