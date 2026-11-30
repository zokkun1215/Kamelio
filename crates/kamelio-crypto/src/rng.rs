//! CSPRNG(暗号学的擬似乱数生成器)の単一入口。
//!
//! OS の乱数源(getrandom)を `rand_core` の `CryptoRng` として使えるようにする。
//! 鍵生成・ノンス生成・ランダム遅延など、すべての乱数はここから取得する。

use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};

/// OS 乱数源を `CryptoRng` として使うための型。
///
/// `SysRng` は失敗しうる `TryRng` だが、OS 乱数源の失敗時に継続するより
/// 停止する方が安全(フェイルクローズ)なので、`UnwrapErr` で失敗時 panic とする。
pub type CsRng = UnwrapErr<SysRng>;

/// CSPRNG を返す。返り値は `CryptoRng` を実装し、鍵生成 API に直接渡せる。
pub fn csprng() -> CsRng {
    UnwrapErr(SysRng)
}

/// `N` バイトのランダムな固定長配列を返す。
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut rng = csprng();
    let mut out = [0u8; N];
    rng.fill_bytes(&mut out);
    out
}

/// `len` バイトのランダムなバイト列を返す。
pub fn random_vec(len: usize) -> Vec<u8> {
    let mut rng = csprng();
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out);
    out
}

/// `getrandom::SysRng` をそのまま返す。
/// `TryCryptoRng`(失敗しうる RNG)を要求する API(ML-DSA の署名など)用。
pub fn sys_rng() -> SysRng {
    SysRng
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_are_random() {
        let a = random_bytes::<32>();
        let b = random_bytes::<32>();
        assert_ne!(a, b);
        assert!(a.iter().any(|&x| x != 0));
    }

    #[test]
    fn csprng_implements_crypto_rng() {
        fn assert_crypto_rng<T: rand_core::CryptoRng>(_: &mut T) {}
        let mut rng = csprng();
        assert_crypto_rng(&mut rng);
    }
}
