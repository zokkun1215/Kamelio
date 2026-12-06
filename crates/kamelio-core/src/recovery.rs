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
///
/// フレーズはエントロピーと等価な秘密なので、文字列は `Zeroizing` で保持し
/// 破棄時に消去する。
#[derive(Clone)]
pub struct RecoveryPhrase {
    phrase: Zeroizing<String>,
}

impl RecoveryPhrase {
    /// CSPRNG で新しいエントロピーを生成し、フレーズを作る。
    pub fn generate() -> (Self, Zeroizing<[u8; ENTROPY_LEN]>) {
        let entropy = Zeroizing::new(kamelio_crypto::rng::random_bytes());
        let phrase = encode_entropy(&entropy);
        (RecoveryPhrase { phrase }, entropy)
    }

    /// 保管済みのエントロピーからフレーズを作り直す(ロック解除中の再表示用)。
    pub fn from_entropy(entropy: &[u8; ENTROPY_LEN]) -> Self {
        RecoveryPhrase {
            phrase: encode_entropy(entropy),
        }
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
            phrase: Zeroizing::new(input.trim().to_string()),
        }
    }
}

/// 1 語あたりのビット数。
const BITS_PER_WORD: usize = 11;

/// エントロピーを 24 語にエンコードする(BIP-39 方式)。
///
/// ビット列を文字列で組み立てると秘密がゼロ化されない一時バッファに
/// 残るため、ビット演算で直接語の索引を取り出す。
fn encode_entropy(entropy: &[u8; ENTROPY_LEN]) -> Zeroizing<String> {
    let wordlist = words();
    debug_assert_eq!(wordlist.len(), 2048);

    // チェックサム: SHA-256 の先頭 8 bit(256/32)。
    // 264 bit = エントロピー 256 bit || チェックサム 8 bit。
    let mut data = Zeroizing::new([0u8; ENTROPY_LEN + 1]);
    data[..ENTROPY_LEN].copy_from_slice(entropy);
    data[ENTROPY_LEN] = sha256(entropy)[0];

    // 最長 8 文字 × 24 語 + 区切り 23 個に収まる容量を先に確保し、
    // 再確保による秘密のコピー残留を避ける。
    let mut out = Zeroizing::new(String::with_capacity(WORD_COUNT * 9));
    for i in 0..WORD_COUNT {
        let mut idx = 0usize;
        for b in 0..BITS_PER_WORD {
            let pos = i * BITS_PER_WORD + b;
            let bit = (data[pos / 8] >> (7 - (pos % 8))) & 1;
            idx = (idx << 1) | bit as usize;
        }
        if i > 0 {
            out.push(' ');
        }
        // idx は 11 bit なので常に 2048 語のリスト内。
        out.push_str(wordlist.get(idx).copied().unwrap_or_default());
    }
    out
}

/// 24 語をエントロピーにデコードし、チェックサムを検証する。
fn decode_entropy(phrase: &str) -> CoreResult<Zeroizing<[u8; ENTROPY_LEN]>> {
    let wordlist = words();
    let parts: Vec<&str> = phrase.split_whitespace().collect();
    if parts.len() != WORD_COUNT {
        return Err(CoreError::InvalidRecoveryPhrase);
    }

    let mut data = Zeroizing::new([0u8; ENTROPY_LEN + 1]);
    for (i, w) in parts.iter().enumerate() {
        let idx = wordlist
            .iter()
            .position(|x| x == w)
            .ok_or(CoreError::InvalidRecoveryPhrase)?;
        for b in 0..BITS_PER_WORD {
            let bit = ((idx >> (BITS_PER_WORD - 1 - b)) & 1) as u8;
            let pos = i * BITS_PER_WORD + b;
            data[pos / 8] |= bit << (7 - (pos % 8));
        }
    }

    let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
    entropy.copy_from_slice(&data[..ENTROPY_LEN]);
    let checksum = data[ENTROPY_LEN];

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
    fn bip39_known_vectors() {
        // BIP-39 公式テストベクタ(256 bit)。ビット演算での分割が正しいこと。
        let zero = [0u8; 32];
        let phrase = encode_entropy(&zero);
        let expected_zero = format!("{} art", vec!["abandon"; 23].join(" "));
        assert_eq!(phrase.as_str(), expected_zero);
        assert_eq!(*decode_entropy(&phrase).unwrap(), zero);

        let ff = [0xffu8; 32];
        let phrase = encode_entropy(&ff);
        let expected_ff = format!("{} vote", vec!["zoo"; 23].join(" "));
        assert_eq!(phrase.as_str(), expected_ff);
        assert_eq!(*decode_entropy(&phrase).unwrap(), ff);

        let x80 = [0x80u8; 32];
        let phrase = encode_entropy(&x80);
        assert_eq!(
            phrase.as_str(),
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd \
             amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"
        );
    }

    #[test]
    fn checksum_mismatch_rejected() {
        // 末尾語を変えるとチェックサム不一致。
        let zero_bad = format!("{} abandon", vec!["abandon"; 23].join(" "));
        assert!(decode_entropy(&zero_bad).is_err());
    }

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
        // 語リストにない語は必ず拒否する。
        let (phrase, _) = RecoveryPhrase::generate();
        let mut parts: Vec<&str> = phrase.as_str().split_whitespace().collect();
        parts[0] = "notaword";
        let bad = RecoveryPhrase::parse(&parts.join(" "));
        assert!(bad.to_entropy().is_err());
        // 語の差し替えはチェックサム(8 bit)で検出される。乱数フレーズでは
        // 1/256 で偶然一致するため、決定的なベクタで確認する
        // (全ゼロのエントロピー: 先頭語 abandon → ability でチェックサム不一致)。
        let zero = encode_entropy(&[0u8; ENTROPY_LEN]);
        let mut zparts: Vec<&str> = zero.split_whitespace().collect();
        zparts[0] = "ability";
        assert!(decode_entropy(&zparts.join(" ")).is_err());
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
