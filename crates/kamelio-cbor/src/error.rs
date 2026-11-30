//! CBOR コーデックのエラー型。

use core::fmt;

/// CBOR のエンコード/デコードエラー。
///
/// デコードエラーはすべて「受理しない」ことを意味し、
/// 部分受理や警告付き受理は存在しない(§12.6)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CborError {
    /// 入力が途中で切れた。
    UnexpectedEof,
    /// 最短形式でない整数・長さエンコード。
    NonMinimalEncoding,
    /// 不定長アイテムまたは予約済み追加情報(28-30)。
    IndefiniteOrReserved,
    /// プロファイルでサポートしない型(浮動小数点・タグ・単純値)。
    UnsupportedType,
    /// テキスト以外のマップキー。
    NonTextKey,
    /// 不正な UTF-8。
    InvalidUtf8,
    /// 重複したマップキー。
    DuplicateKey,
    /// canonical order に並んでいないマップキー。
    NonCanonicalKeyOrder,
    /// トップレベル値の後に残余バイトがある。
    TrailingBytes,
    /// 深度上限超過。
    DepthLimit,
    /// サイズ上限超過。
    SizeLimit,
    /// 整数が表現範囲を超えた。
    IntegerOverflow,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            CborError::UnexpectedEof => "unexpected end of input",
            CborError::NonMinimalEncoding => "non-minimal integer or length encoding",
            CborError::IndefiniteOrReserved => "indefinite-length item or reserved additional info",
            CborError::UnsupportedType => "unsupported type (float, tag, or simple value)",
            CborError::NonTextKey => "non-text map key",
            CborError::InvalidUtf8 => "invalid UTF-8 in text string",
            CborError::DuplicateKey => "duplicate map key",
            CborError::NonCanonicalKeyOrder => "map keys not in canonical order",
            CborError::TrailingBytes => "trailing bytes after top-level value",
            CborError::DepthLimit => "nesting depth limit exceeded",
            CborError::SizeLimit => "input size limit exceeded",
            CborError::IntegerOverflow => "integer out of range",
        };
        f.write_str(s)
    }
}

impl std::error::Error for CborError {}
