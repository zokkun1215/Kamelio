//! kamelio-session — 初回鍵合意(KIKA v1)とラチェット付き 1-to-1 セッション。
//!
//! ## KIKA v1(概要書 §15 / §16)
//!
//! PQXDH 型のハイブリッド初回鍵合意。X25519 の DH 群と ML-KEM-1024 の
//! 共有秘密を HKDF で統合し、どちらか一方の方式が残っていれば秘密性が
//! 保たれる構造にする。
//!
//! ```text
//! DH1 = DH(IK_A, SPK_B)     DH2 = DH(EK_A, IK_B)
//! DH3 = DH(EK_A, SPK_B)     DH4 = DH(EK_A, OPK_B)   ※OPK 使用時のみ
//! SS1 = KEM(PQSPK_B)        SS2 = KEM(PQOPK_B)      ※PQOPK 使用時のみ
//! SK  = HKDF(F || DH1..DH4 || SS1 || SS2, transcript)
//! ```
//!
//! F は X3DH に倣った 32 バイトの 0xFF プレフィックス。トランスクリプト
//! ハッシュで両者の鍵・プレキー ID を束縛し、バンドル差し替えを検出可能にする。
//!
//! ## Double Ratchet(概要書 §15)
//!
//! 初回共有秘密 SK をルート鍵として Double Ratchet を回す。
//! DH ラチェットは X25519。継続的な耐量子ラチェット(SPQR 型)は
//! 将来のスイートで導入する(現行は初期合意で耐量子性を確保する方針)。

pub mod error;
pub mod kika;
pub mod ratchet;
pub mod session;

pub use error::{SessionError, SessionResult};
pub use session::{InitialMessage, RatchetedMessage, Session};
