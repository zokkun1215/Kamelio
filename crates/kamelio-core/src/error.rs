//! kamelio-core のエラー型。

use core::fmt;
use kamelio_crypto::CryptoError;

/// kamelio-core のエラー。
#[derive(Debug)]
pub enum CoreError {
    /// 暗号プリミティブ層のエラー。
    Crypto(CryptoError),
    /// CBOR のエンコード/デコードエラー。
    Cbor(kamelio_cbor::CborError),
    /// オブジェクトの必須フィールドが欠けているか、型が不正。
    MalformedObject(&'static str),
    /// 署名の検証に失敗した。
    InvalidSignature,
    /// 署名チェーン(ルート鍵→端末鍵)の検証に失敗した。
    InvalidSignatureChain,
    /// 署名オブジェクトの version が巻き戻っている(§17)。
    VersionRollback { current: u64, received: u64 },
    /// 同じ version で内容の異なるオブジェクトを観測した(§17)。
    VersionConflict(u64),
    /// オブジェクトの有効期限切れ。
    Expired,
    /// リカバリーフレーズが不正(チェックサム不一致・未知の語)。
    InvalidRecoveryPhrase,
    /// Vault のパスワード不一致または改ざん。
    VaultAuth,
    /// Vault フォーマットが不正。
    VaultFormat,
    /// 暗号スイートの不一致(ダウングレード防止、§12.2)。
    SuiteMismatch,
    /// 端末が失効している、または端末リストに存在しない。
    DeviceRevokedOrUnknown,
    /// プレキーが不正(署名なし・期限切れ・再利用)。
    InvalidPrekey,
    /// 入出力エラー。
    Io(std::io::Error),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Crypto(e) => write!(f, "crypto error: {e}"),
            CoreError::Cbor(e) => write!(f, "CBOR error: {e}"),
            CoreError::MalformedObject(what) => write!(f, "malformed object: {what}"),
            CoreError::InvalidSignature => write!(f, "invalid signature"),
            CoreError::InvalidSignatureChain => write!(f, "invalid signature chain"),
            CoreError::VersionRollback { current, received } => write!(
                f,
                "version rollback: current {current}, received {received}"
            ),
            CoreError::VersionConflict(v) => {
                write!(f, "conflicting content for version {v}")
            }
            CoreError::Expired => write!(f, "object expired"),
            CoreError::InvalidRecoveryPhrase => write!(f, "invalid recovery phrase"),
            CoreError::VaultAuth => write!(f, "vault authentication failed"),
            CoreError::VaultFormat => write!(f, "invalid vault format"),
            CoreError::SuiteMismatch => write!(f, "crypto suite mismatch"),
            CoreError::DeviceRevokedOrUnknown => write!(f, "device revoked or unknown"),
            CoreError::InvalidPrekey => write!(f, "invalid prekey"),
            CoreError::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<CryptoError> for CoreError {
    fn from(e: CryptoError) -> Self {
        CoreError::Crypto(e)
    }
}

impl From<kamelio_cbor::CborError> for CoreError {
    fn from(e: kamelio_cbor::CborError) -> Self {
        CoreError::Cbor(e)
    }
}

impl From<std::io::Error> for CoreError {
    fn from(e: std::io::Error) -> Self {
        CoreError::Io(e)
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
