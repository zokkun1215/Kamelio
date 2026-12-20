//! kamelio-core — アカウント・鍵階層・署名オブジェクト・Vault。
//!
//! 概要書 v2.0 の Phase 1(鍵管理・Vault)と、プロトコルのデータ面を実装する。
//!
//! - §12.6 署名オブジェクトの種類ラベルと Deterministic CBOR
//! - §13 鍵階層(RK / RK_next / 端末鍵 / プレキー)
//! - §12.3 用途別鍵導出の分離
//! - §13.6 リカバリーフレーズ
//! - §14.5 Ed25519 + ML-DSA のハイブリッド署名(両方必須の AND モード)
//! - §18.4 端末別メールボックス認証
//! - §24.4 相当の暗号化 Vault ファイル形式

pub mod account;
pub mod attachment;
pub mod derive;
pub mod error;
pub mod hybrid;
pub mod keys;
pub mod labels;
pub mod link;
pub mod mailbox;
pub mod objects;
pub mod prekey;
pub mod recovery;
pub mod space;
pub mod suite;
pub mod vault;
pub mod verify;

pub use error::{CoreError, CoreResult};
