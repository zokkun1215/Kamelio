//! ML-KEM-1024 耐量子鍵カプセル化(FIPS 203、概要書 §12.1)。
//!
//! 初回鍵合意(PQSPK/PQOPK)と耐量子ラチェットの土台。
//!
//! ## 暗号学的な注意
//!
//! ML-KEM のデカプセル化は暗黙拒否(implicit rejection)であり、不正な
//! カプセル暗号文に対してもエラーを返さず無関係な共有秘密を返す。
//! 不正検出は上位プロトコルの認証(メッセージ認証・トランスクリプト束縛)で
//! 行うため、ここで失敗しないことは仕様どおり。

use crate::{CryptoError, CryptoResult};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, Seed, TryKeyInit};
use zeroize::Zeroizing;

/// ML-KEM-1024 カプセル化(公開)鍵長(バイト)。
pub const EK_LEN: usize = 1568;
/// ML-KEM-1024 カプセル暗号文長(バイト)。
pub const CT_LEN: usize = 1568;
/// デカプセル化鍵シード長(バイト)。FIPS 203 の鍵シリアライズ形式。
pub const DK_SEED_LEN: usize = 64;
/// 共有秘密長(バイト)。
pub const SS_LEN: usize = 32;

/// ML-KEM-1024 デカプセル化(秘密)鍵。
pub struct MlKemDecapsulationKey(DecapsulationKey<MlKem1024>);

impl MlKemDecapsulationKey {
    /// CSPRNG から新規生成する。
    pub fn generate() -> Self {
        let mut seed_bytes: [u8; DK_SEED_LEN] = crate::rng::random_bytes();
        let mut seed = Seed::try_from(&seed_bytes[..]).expect("seed length is fixed");
        seed_bytes.zeroize();
        let dk = DecapsulationKey::from_seed(seed);
        seed.zeroize();
        MlKemDecapsulationKey(dk)
    }

    /// 64 バイトのシードから復元する(§13.5 のプレキー保管用)。
    pub fn from_seed_bytes(seed: &[u8; DK_SEED_LEN]) -> Self {
        let mut seed_arr = Seed::try_from(&seed[..]).expect("seed length is fixed");
        let dk = DecapsulationKey::from_seed(seed_arr);
        seed_arr.zeroize();
        MlKemDecapsulationKey(dk)
    }

    /// シードとしてエクスポートする。ゼロ化つきで返す。
    pub fn to_seed_bytes(&self) -> CryptoResult<Zeroizing<[u8; DK_SEED_LEN]>> {
        let mut seed = self.0.to_seed().ok_or(CryptoError::InvalidKemKey)?;
        let mut out = Zeroizing::new([0u8; DK_SEED_LEN]);
        out.copy_from_slice(seed.as_slice());
        seed.zeroize();
        Ok(out)
    }

    /// 対応するカプセル化(公開)鍵を取り出す。
    pub fn encapsulation_key(&self) -> MlKemEncapsulationKey {
        MlKemEncapsulationKey(self.0.encapsulation_key().clone())
    }

    /// カプセル暗号文をデカプセル化する。
    ///
    /// 不正な入力でも失敗しない(暗黙拒否)。認証は上位で行うこと。
    pub fn decapsulate(&self, ciphertext: &[u8]) -> CryptoResult<Zeroizing<[u8; SS_LEN]>> {
        let mut shared = self
            .0
            .decapsulate_slice(ciphertext)
            .map_err(|_| CryptoError::InvalidLength)?;
        let mut out = Zeroizing::new([0u8; SS_LEN]);
        out.copy_from_slice(shared.as_slice());
        shared.zeroize();
        Ok(out)
    }
}

/// ML-KEM-1024 カプセル化(公開)鍵。
#[derive(Clone)]
pub struct MlKemEncapsulationKey(EncapsulationKey<MlKem1024>);

impl MlKemEncapsulationKey {
    /// バイト列からデコードする。FIPS 203 の鍵検証(係数の剰余検査)を含む。
    pub fn from_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != EK_LEN {
            return Err(CryptoError::InvalidLength);
        }
        EncapsulationKey::new_from_slice(bytes)
            .map(MlKemEncapsulationKey)
            .map_err(|_| CryptoError::InvalidKemKey)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().as_slice().to_vec()
    }

    /// カプセル化する。`(カプセル暗号文, 共有秘密)` を返す。
    pub fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; SS_LEN]>) {
        let (ct, mut shared) = self.0.encapsulate_with_rng(&mut crate::rng::csprng());
        let mut ss = Zeroizing::new([0u8; SS_LEN]);
        ss.copy_from_slice(shared.as_slice());
        shared.zeroize();
        (ct.as_slice().to_vec(), ss)
    }
}

use zeroize::Zeroize;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_fips203() {
        let dk = MlKemDecapsulationKey::generate();
        let ek = dk.encapsulation_key();
        assert_eq!(ek.to_bytes().len(), EK_LEN);
        let (ct, ss) = ek.encapsulate();
        assert_eq!(ct.len(), CT_LEN);
        assert_eq!(ss.len(), SS_LEN);
    }

    #[test]
    fn encaps_decaps_roundtrip() {
        let dk = MlKemDecapsulationKey::generate();
        let ek = dk.encapsulation_key();
        let (ct, ss_send) = ek.encapsulate();
        let ss_recv = dk.decapsulate(&ct).unwrap();
        assert_eq!(ss_send, ss_recv);
    }

    #[test]
    fn different_parties_differ() {
        let dk1 = MlKemDecapsulationKey::generate();
        let dk2 = MlKemDecapsulationKey::generate();
        let (ct, ss) = dk1.encapsulation_key().encapsulate();
        let wrong = dk2.decapsulate(&ct).unwrap();
        // 暗黙拒否: エラーではなく無関係な共有秘密が返る。
        assert_ne!(ss, wrong);
    }

    #[test]
    fn seed_roundtrip() {
        let dk = MlKemDecapsulationKey::generate();
        let seed = dk.to_seed_bytes().unwrap();
        let restored = MlKemDecapsulationKey::from_seed_bytes(&seed);
        assert_eq!(
            dk.encapsulation_key().to_bytes(),
            restored.encapsulation_key().to_bytes()
        );
    }

    #[test]
    fn invalid_ek_length_rejected() {
        assert_eq!(
            MlKemEncapsulationKey::from_bytes(&[0u8; 100]).err(),
            Some(CryptoError::InvalidLength)
        );
    }
}
