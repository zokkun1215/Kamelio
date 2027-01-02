//! kamelio-client — クライアント状態機械。
//!
//! アカウント・セッション・会話を束ね、送受信パイプラインを提供する。
//! ネットワーク I/O は持たず、入出力はすべてバイト列。配送は
//! `kamelio-delivery`、暗号化は `kamelio-session` に委譲する。
//!
//! - 送信: 初回は KIKA でセッションを確立し InitialMessage で包む。
//!   以降はラチェット付きメッセージのみ(§15)
//! - 受信: 複数預け先から届いた暗号文は msg_id で重複排除する(§7.2)
//! - 会話: seq による欠落・順序変更の検出(§7.3)

pub mod client;
pub mod message;
pub mod moderation;
pub mod feed;
pub mod group;
pub mod snapshot;
pub mod social;

pub use client::{Client, ClientError, ClientResult, PeerDevice};
pub use group::{GroupEvent, PromoteGroupOutcome};
pub use kamelio_group::{DistributionMessage, MemberEntry, MAX_GROUP_MEMBERS};
pub use message::{conversation_id, ConversationId, MessageContent, ReceivedMessage};
