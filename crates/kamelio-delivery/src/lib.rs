//! kamelio-delivery — 配送層(概要書 §7 / §18)。
//!
//! メールボックスノードは暗号文の保管と受け渡しだけを行い、平文や
//! 通信相手を知らない(§1 の設計思想)。このクレートはノード側の
//! 保管・認証ロジックと、配送エンベロープの形式を実装する。
//!
//! - 取得(Read)・受領確認(Ack)・削除(Delete)は端末別ケイパビリティの
//!   証明を要求する(§18.4、proof は `kamelio-core::mailbox`)
//! - チャレンジは使い捨てで、証明検証の成否にかかわらず消費する
//!   (リプレイと総当たりの双方を防ぐ)
//! - リレーからの保存応答だけを配達完了として扱わない(§7.3)。
//!   このクレートはあくまで保管層であり、E2EE 受領確認はセッション層の責務

pub mod journal;
pub mod node;
pub mod objects;
pub mod pow;
pub mod reactions;
pub mod recent;

pub use node::{
    is_onion_addr, resolve_routable, routable_discovered_addr, valid_node_addr, Caps, DeliveryError,
    DeliveryResult, Envelope, MailboxNode, RestoredAuthorBacklog, RestoredPost,
};
pub use objects::ObjectStore;
