//! セッション層のエラー。

use kamelio_core::CoreError;
use kamelio_crypto::CryptoError;

#[derive(Debug)]
pub enum SessionError {
    Crypto(CryptoError),
    Core(CoreError),
    Cbor(kamelio_cbor::CborError),
    /// メッセージ形式の不正。
    MalformedMessage(&'static str),
    /// 認証付き復号の失敗(改ざん・鍵不一致)。
    DecryptFailed,
    /// 未知のプレキー ID が指定された。
    UnknownPrekey,
    /// スキップ数の上限超過(DoS 対策)。
    ChainTooFarAhead,
    /// 重複メッセージ(既に使用済みのメッセージ鍵)。
    DuplicateMessage,
    /// セッション状態が不正(初期化順序の誤りなど)。
    InvalidState(&'static str),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Crypto(e) => write!(f, "crypto: {e}"),
            SessionError::Core(e) => write!(f, "core: {e}"),
            SessionError::Cbor(e) => write!(f, "cbor: {e}"),
            SessionError::MalformedMessage(w) => write!(f, "malformed message: {w}"),
            SessionError::DecryptFailed => write!(f, "decryption failed"),
            SessionError::UnknownPrekey => write!(f, "unknown prekey"),
            SessionError::ChainTooFarAhead => write!(f, "chain too far ahead"),
            SessionError::DuplicateMessage => write!(f, "duplicate message"),
            SessionError::InvalidState(w) => write!(f, "invalid state: {w}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<CryptoError> for SessionError {
    fn from(e: CryptoError) -> Self {
        SessionError::Crypto(e)
    }
}
impl From<CoreError> for SessionError {
    fn from(e: CoreError) -> Self {
        SessionError::Core(e)
    }
}
impl From<kamelio_cbor::CborError> for SessionError {
    fn from(e: kamelio_cbor::CborError) -> Self {
        SessionError::Cbor(e)
    }
}

pub type SessionResult<T> = Result<T, SessionError>;
