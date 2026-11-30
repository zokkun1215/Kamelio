//! グループのエラー型。

use kamelio_cbor::CborError;
use kamelio_core::error::CoreError;
use kamelio_crypto::CryptoError;

#[derive(Debug)]
pub enum GroupError {
    Crypto(CryptoError),
    Core(CoreError),
    Cbor(CborError),
    /// 未知のグループ・送信者。
    UnknownGroupOrSender,
    /// エポック不一致(旧エポックのメッセージは拒否)。
    EpochMismatch { current: u64, received: u64 },
    /// メッセージの巻き戻しまたは大きすぎる先読み。
    IterationRollback,
    /// スキップキャッシュ容量超過(DoS 防止)。
    SkipCapacityExceeded,
    /// 署名検証失敗(メンバーによるなりすましの可能性)。
    InvalidSignature,
    /// 権限のない操作(作成者以外の名簿更新など)。
    Unauthorized,
    /// グループ人数上限超過。
    CapacityExceeded,
    /// 自分自身は名簿操作の対象にできない。
    SelfTargeted,
}

impl From<CryptoError> for GroupError {
    fn from(e: CryptoError) -> Self {
        GroupError::Crypto(e)
    }
}
impl From<CoreError> for GroupError {
    fn from(e: CoreError) -> Self {
        GroupError::Core(e)
    }
}
impl From<CborError> for GroupError {
    fn from(e: CborError) -> Self {
        GroupError::Cbor(e)
    }
}

impl std::fmt::Display for GroupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for GroupError {}

pub type GroupResult<T> = Result<T, GroupError>;
