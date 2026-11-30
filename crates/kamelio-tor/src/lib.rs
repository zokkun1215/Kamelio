//! kamelio Tor トランスポート(概要書 §5 / §6 / §10)。
//!
//! - 通信モード(§5): スタンダード / リレー / オニオン / ストリクト
//! - 接続ポリシー: モードとアドレス種別から接続可否を決定する純粋ロジック
//! - Arti 統合(feature `arti`): 内蔵 Tor クライアント(§6.1)
//!
//! ポリシーロジックは Tor 接続なしで完全にテストできるよう分離する。
//! Arti 実装部は `arti` feature でのみコンパイルされる。

pub mod addr;
pub mod mode;
pub mod policy;

#[cfg(feature = "arti")]
pub mod tor;
