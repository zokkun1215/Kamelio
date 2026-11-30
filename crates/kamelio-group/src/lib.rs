//! グループメッセージング: Sender Keys 方式(§20, ADR 0004)。
//!
//! 概要書 §20.2 の正式決定(選択肢 4)に基づく。MLS は使わず、
//! Signal/WhatsApp 系の Sender Keys を kamelio 暗号スイートで構成する:
//!
//! - メッセージ暗号: Camellia-256/GCM(§12 統一方針に整合)
//! - 送信鍵チェーン: HMAC-SHA256 による一方向ラチェット
//! - 鍵配布: 既存の 1対1 KIKA セッション経由(PQ 保護)
//! - 送信者認証: 端末ハイブリッド署名(メンバー間なりすまし防止)
//!
//! ## v1 の既知の限界(正直な記録)
//!
//! - FS/PCS は MLS より弱い。送信鍵チェーンは一方向で過去は守れるが、
//!   メンバーの状態が漏洩すると再鍵まで将来分が読まれる
//! - 名簿は作成者が権威を持つ(メンバーは作成者の更新のみ受理)
//! - 全ペアに 1対1 セッションが必要(数十人規模までが現実的)
//! - 大規模・高回転グループには将来 PQ 対応 MLS への移行を検討する

pub mod chain;
pub mod error;
pub mod session;

pub use chain::{ReceiverChain, SenderChain};
pub use error::{GroupError, GroupResult};
pub use session::{
    DistributionMessage, GroupMessage, GroupSession, MemberEntry, RemovedSelf, MAX_GROUP_MEMBERS,
};
