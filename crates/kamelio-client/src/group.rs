//! グループ機能のクライアント統合(§20, ADR 0004)。
//!
//! Sender Keys のグループ状態をクライアントに保持し、制御メッセージと
//! グループメッセージを既存の 1対1 E2EE チャネルで流通させる。
//!
//! ## 設計上の重要な性質
//!
//! - グループの暗号文・制御メッセージはすべて 1対1 チャネルの内側を
//!   流れる。ノードはグループの存在・メンバー構成を一切知りえない
//! - Sender Keys の暗号化は 1 回だけ。各メンバーへの配送は外側の
//!   1対1 暗号が担う(ペイロードは共通、外装だけ相手ごと)
//! - 内外二重の暗号化で、グループも PQ 保護される(外装が KIKA ハイブリッド)
//!
//! ## v1 の限界
//!
//! - グループ状態はスナップショットに永続化されない(再起動で失われる)。
//!   永続化は鍵階層のバックアップ設計と一体で行う必要があり後続対応。
//! - 名簿の権威は作成者。作成者がいなくなったグループは更新できない。

use crate::client::{Client, ClientError, ClientResult, PeerDevice};
use crate::message::MessageContent;
use kamelio_core::keys::{AccountId, DeviceId};
use kamelio_crypto::rng::random_bytes;
use kamelio_group::{DistributionMessage, GroupSession, MemberEntry};

/// 受信したグループイベント。
#[derive(Debug)]
pub enum GroupEvent {
    /// グループに招待された(初期配布を受信)。
    Invited { group_id: [u8; 32] },
    /// 名簿が更新された。
    RosterUpdated { group_id: [u8; 32], epoch: u64 },
    /// グループから外された。
    Removed { group_id: [u8; 32] },
    /// グループメッセージを復号した。
    Message {
        group_id: [u8; 32],
        sender: AccountId,
        body: Vec<u8>,
    },
    /// 制御メッセージやペイロードの処理に失敗した(攻撃または不整合)。
    Error { group_id: Option<[u8; 32]>, reason: String },
}

impl Client {
    /// グループを作成する。返り値はグループ ID。
    pub fn create_group(&mut self) -> [u8; 32] {
        let gs = GroupSession::create(
            self.account().account_id(),
            self.account().device().device_id(),
            &self.account().device().verifying_key().to_bytes(),
        );
        let id = gs.group_id;
        self.groups.insert(id, gs);
        id
    }

    /// 自分のメンバーエントリ(グループへの招待に必要)。
    pub fn member_entry(&self) -> MemberEntry {
        MemberEntry {
            account: self.account().account_id(),
            device: self.account().device().device_id(),
            device_vk: self.account().device().verifying_key().to_bytes(),
        }
    }

    /// グループにメンバーを追加する(作成者のみ)。
    pub fn group_add_member(
        &mut self,
        group: &[u8; 32],
        entry: MemberEntry,
    ) -> ClientResult<()> {
        let gs = self
            .groups
            .get_mut(group)
            .ok_or(ClientError::Verification)?;
        gs.add_member(entry).map_err(|_| ClientError::Verification)?;
        Ok(())
    }

    /// グループからメンバーを削除する(作成者のみ)。
    pub fn group_remove_member(
        &mut self,
        group: &[u8; 32],
        account: &AccountId,
        device: &DeviceId,
    ) -> ClientResult<()> {
        let gs = self
            .groups
            .get_mut(group)
            .ok_or(ClientError::Verification)?;
        gs.remove_member(account, device)
            .map_err(|_| ClientError::Verification)?;
        Ok(())
    }

    /// グループのメンバー一覧。
    pub fn group_members(&self, group: &[u8; 32]) -> Vec<MemberEntry> {
        self.groups
            .get(group)
            .map(|g| g.members().to_vec())
            .unwrap_or_default()
    }

    /// 配布メッセージを組み立てて相手に送信する(E2EE 制御メッセージ)。
    ///
    /// `roster_only` が false なら自分のチェーンシードつき配布。
    /// 送信は既存の 1対1 チャネルを使う(必要なら KIKA で確立される)。
    pub fn send_group_distribution(
        &mut self,
        peer: &PeerDevice,
        group: &[u8; 32],
        roster_only: bool,
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        let dist = {
            let gs = self
                .groups
                .get(group)
                .ok_or(ClientError::Verification)?;
            if roster_only {
                gs.roster_update_distribution()
            } else {
                gs.distribution_for_self()
            }
        };
        let signed = dist
            .encode_signed(self.account().device().signing_key())
            .map_err(|_| ClientError::Verification)?;
        self.send_control_payload(peer, signed, true, now)
    }

    /// 制御/ペイロードを包んだメッセージを組み立てて暗号化する共通部。
    fn send_control_payload(
        &mut self,
        peer: &PeerDevice,
        payload: Vec<u8>,
        is_control: bool,
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        let conv = crate::message::conversation_id(&self.account().account_id(), &peer.account);
        let seq = *self.send_seqs.entry(conv).or_insert(0);
        let content = MessageContent {
            msg_id: random_bytes(),
            seq,
            created_at: now,
            body: String::new(),
            expire_after_secs: None,
            view_once: false,
            revoke_envelope: None,
            group_control: if is_control { Some(payload.clone()) } else { None },
            group_payload: if is_control { None } else { Some(payload) },
        };
        self.send_content(peer, content)
    }

    /// グループメッセージを Sender Keys で 1 回だけ暗号化する。
    ///
    /// 返り値のペイロードは全メンバー共通。`send_group_payload` で
    /// メンバーごとの 1対1 チャネルに包んで配送する。
    pub fn group_encrypt(&mut self, group: &[u8; 32], plaintext: &[u8]) -> ClientResult<Vec<u8>> {
        // アカウント(不変)とグループ状態(可変)は別フィールドなので同時借用できる。
        let account = &self.account;
        let gs = self
            .groups
            .get_mut(group)
            .ok_or(ClientError::Verification)?;
        gs.encrypt(plaintext, account.device().signing_key())
            .map_err(|_| ClientError::Verification)
    }

    /// 暗号化済みグループペイロードを相手に配送する。
    pub fn send_group_payload(
        &mut self,
        peer: &PeerDevice,
        payload: Vec<u8>,
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        self.send_control_payload(peer, payload, false, now)
    }

    /// 受信した制御メッセージを処理する。
    ///
    /// 配布メッセージの署名は「名簿上の送信者エントリ」の鍵で検証する。
    /// 初期招待ではチャネル認証が根拠となる(1対1 セッションはすでに
    /// 相手を認証済みであり、名簿の自己申告 vk はその束縛で信用される)。
    pub fn handle_group_control(
        &mut self,
        signed_distribution: &[u8],
        sender_hint: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> GroupEvent {
        let dist = match DistributionMessage::decode_signed(signed_distribution, sender_hint) {
            Ok(d) => d,
            Err(_) => {
                return GroupEvent::Error {
                    group_id: None,
                    reason: "bad distribution signature".into(),
                }
            }
        };
        let gid = dist.group_id;
        if let Some(gs) = self.groups.get_mut(&gid) {
            // 既知グループ: 配布を適用。
            let epoch = dist.epoch;
            return match gs.apply_distribution(&dist) {
                Ok(Some(_removed)) => GroupEvent::Removed { group_id: gid },
                Ok(None) => GroupEvent::RosterUpdated {
                    group_id: gid,
                    epoch,
                },
                Err(e) => GroupEvent::Error {
                    group_id: Some(gid),
                    reason: format!("{e:?}"),
                },
            };
        }
        // 未知グループ: 招待として参加。
        match GroupSession::join(
            &dist,
            self.account().account_id(),
            self.account().device().device_id(),
        ) {
            Ok(gs) => {
                self.groups.insert(gid, gs);
                GroupEvent::Invited { group_id: gid }
            }
            Err(e) => GroupEvent::Error {
                group_id: Some(gid),
                reason: format!("{e:?}"),
            },
        }
    }

    /// グループペイロードを復号する。
    pub fn handle_group_payload(&mut self, payload: &[u8]) -> GroupEvent {
        // どのグループかはペイロードをデコードして調べる。
        let msg = match kamelio_group::GroupMessage::decode(payload) {
            Ok(m) => m,
            Err(_) => {
                return GroupEvent::Error {
                    group_id: None,
                    reason: "malformed group payload".into(),
                }
            }
        };
        let gid = msg.group_id;
        let sender = msg.sender;
        let Some(gs) = self.groups.get_mut(&gid) else {
            return GroupEvent::Error {
                group_id: Some(gid),
                reason: "unknown group".into(),
            };
        };
        match gs.decrypt(payload) {
            Ok(body) => GroupEvent::Message {
                group_id: gid,
                sender,
                body,
            },
            Err(e) => GroupEvent::Error {
                group_id: Some(gid),
                reason: format!("{e:?}"),
            },
        }
    }
}
