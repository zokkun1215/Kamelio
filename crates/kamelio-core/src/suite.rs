//! 暗号スイートの識別(概要書 §12.2)。
//!
//! 暗号スイートには一意な ID を割り当て、署名対象・鍵導出情報に含める。
//! 共通鍵暗号は全スイートで Camellia-256 に固定する。

/// kamelio-suite-v1 の識別子。
///
/// 構成(概要書 §12.1):
/// - AEAD: Camellia-256/GCM(ノンス 96 bit、タグ 128 bit)
/// - 古典鍵交換: X25519
/// - 耐量子 KEM: ML-KEM-1024(FIPS 203)
/// - 古典署名: Ed25519
/// - 耐量子署名: ML-DSA-65(FIPS 204)とのハイブリッド(§14.5)
/// - ハッシュ: SHA-256 / KDF: HKDF-SHA-256 / MAC: HMAC-SHA-256
/// - パスワード KDF: Argon2id
/// - エンコード: kamelio Deterministic CBOR プロファイル
pub const SUITE_V1_ID: u16 = 0x0001;

/// スイート識別子の CBOR・署名対象での文字列表現。
pub const SUITE_V1_NAME: &str = "kamelio-suite-v1";

/// プロトコルバージョン。鍵導出とトランスクリプト束縛に含める(§14.2)。
pub const PROTOCOL_VERSION: u16 = 1;

/// 暗号スイートの識別子。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoSuite(pub u16);

impl CryptoSuite {
    pub const V1: CryptoSuite = CryptoSuite(SUITE_V1_ID);

    /// 数値 ID から解釈する。未知のスイートは拒否する(§12.2:
    /// 対応していない暗号方式への無断切り替えの禁止)。
    pub fn from_id(id: u16) -> Option<CryptoSuite> {
        match id {
            SUITE_V1_ID => Some(CryptoSuite::V1),
            _ => None,
        }
    }

    pub fn id(&self) -> u16 {
        self.0
    }

    /// 鍵導出・署名のコンテキストに埋め込むバイト列。
    /// プロトコルバージョンとスイート ID を固定長で連結する。
    pub fn context_bytes(&self) -> [u8; 4] {
        let mut out = [0u8; 4];
        out[0..2].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        out[2..4].copy_from_slice(&self.0.to_be_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_suite_rejected() {
        assert_eq!(CryptoSuite::from_id(0x0002), None);
        assert_eq!(CryptoSuite::from_id(0xffff), None);
        assert_eq!(CryptoSuite::from_id(SUITE_V1_ID), Some(CryptoSuite::V1));
    }
}
