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
//! - 名簿の権威は作成者。作成者がいなくなったグループは更新できない。
//! - メンバーは作成者が配布する名簿の鍵を独立に検証する術を持たない
//!   (作成者が偽のメンバー鍵を混ぜても検出できない。ADR 0004 参照)。
//! - 配布メッセージの順序逆転(メンバーのシード配布が招待より先に届く)
//!   は処理できず、シードは再送されない。大規模化には再送・要求仕組みが必要。

use crate::client::{Client, ClientError, ClientResult, PeerDevice};
use crate::message::MessageContent;
use kamelio_core::keys::{AccountId, DeviceId};
use kamelio_crypto::rng::random_bytes;
pub use kamelio_group::{DistributionMessage, GroupSession, MemberEntry};

/// 検証済み招待の昇格結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromoteGroupOutcome {
    /// 招待から通常の参加枠へ昇格した。
    Activated,
    /// 既に通常参加済み、または対象の招待が無い(変更なし)。
    Unchanged,
    /// 隔離中に作成者が自分を名簿から外していたため、状態を破棄した。
    Removed,
}

/// 受信したグループイベント。
#[derive(Debug)]
pub enum GroupEvent {
    /// グループに招待された(初期配布を受信)。inviter は配布を送った
    /// アカウント(名簿の作成者。検証はチャネル鍵への束縛まで)。
    Invited {
        group_id: [u8; 32],
        inviter: AccountId,
    },
    /// 名簿が更新された(エポックが進み、名簿が変わった)。
    RosterUpdated { group_id: [u8; 32], epoch: u64 },
    /// メンバーのチェーンシード配布だけを取り込んだ(名簿・エポックは不変)。
    SeedInstalled { group_id: [u8; 32], epoch: u64 },
    /// グループから外された。
    Removed { group_id: [u8; 32] },
    /// グループメッセージを復号した。
    Message {
        group_id: [u8; 32],
        sender: AccountId,
        body: zeroize::Zeroizing<Vec<u8>>,
    },
    /// 制御メッセージやペイロードの処理に失敗した(攻撃または不整合)。
    Error { group_id: Option<[u8; 32]>, reason: String },
}

impl Client {
    /// 保持できるグループ数の上限(招待による参加の上限)。
    /// 1 グループの最悪サイズ(名簿 32 人 × 鍵 2 KB + 受信チェーン 31 本 ×
    /// スキップ 256 件)は約 0.5 MB なので、上限分でもスナップショットの
    /// 予算(16 MiB)の半分以内に収まる。
    pub const MAX_GROUPS: usize = 16;

    /// 墓標の保持上限(追放枠・明示的退出枠それぞれ)。
    pub const MAX_GROUP_TOMBSTONES: usize = 1024;
    /// 1 人の作成者からの追放由来墓標の保持上限。
    /// 単一の悪意ある相手が招待+追放を繰り返して他者の墓標を押し出すのを防ぐ。
    pub const MAX_REMOVED_TOMBSTONES_PER_CREATOR: usize = 64;
    /// 1 人の作成者からの招待で参加できるグループ数の上限。
    pub const MAX_GROUPS_PER_CREATOR: usize = 4;
    /// 未関連付けセッション(未検証の相手)からの招待グループの上限。
    /// 通常の参加枠(`MAX_GROUPS`)と分離し、見知らぬ相手が正規の枠を枯渇させられないようにする。
    pub const MAX_UNASSOCIATED_GROUPS: usize = 8;
    /// 同一の未関連付けセッション検証鍵から保持できる招待グループの上限。
    pub const MAX_UNASSOCIATED_GROUPS_PER_VK: usize = 2;

    /// 墓標が存在するか(退出済み・追放済みのいずれか)。
    pub(crate) fn is_group_tombstoned(&self, group: &[u8; 32]) -> bool {
        self.left_group_tombstones.contains_key(group) || self.group_tombstones.contains_key(group)
    }

    /// 墓標を消し、そのグループへの再招待を受け付けるようにする
    /// (利用者が明示的に再参加に同意した場合に使う)。
    pub fn forget_group_tombstone(&mut self, group: &[u8; 32]) -> bool {
        let mut removed = false;
        if self.group_tombstones.remove(group).is_some() {
            self.group_tombstone_order.retain(|g| g != group);
            removed = true;
        }
        if self.left_group_tombstones.remove(group).is_some() {
            self.left_group_tombstone_order.retain(|g| g != group);
            removed = true;
        }
        removed
    }

    /// グループから抜ける(ローカル状態を破棄する)。保持していれば true。
    ///
    /// 招待は自動参加なので、望まない招待で上限 `MAX_GROUPS` が埋まった場合は
    /// アプリケーションがこれで枠を解放する。抜けたグループには明示的退出枠の
    /// 墓標を残し、他者からの追放連打で押し出されないようにする。
    pub fn leave_group(&mut self, group: &[u8; 32]) -> bool {
        match self.groups.remove(group) {
            Some(gs) => {
                self.unassociated_groups.remove(group);
                self.add_left_group_tombstone(*group, gs.creator, gs.epoch);
                true
            }
            None => false,
        }
    }

    /// 招待者(作成者)のアカウントと端末鍵の対応が検証済みで、通常の
    /// グループとして有効化されているか。
    pub fn group_is_quarantined(&self, group: &[u8; 32]) -> bool {
        self.unassociated_groups.contains_key(group)
            || self
                .groups
                .get(group)
                .is_some_and(|g| g.is_quarantined())
    }

    /// 隔離中の招待を利用者が承認済みか(招待者の検証待ち)。
    pub fn group_is_quarantine_accepted(&self, group: &[u8; 32]) -> bool {
        self.groups
            .get(group)
            .is_some_and(|g| g.is_quarantined() && g.is_quarantine_accepted())
    }

    /// 通常参加枠の容量に数えるグループか。未関連付け招待のうち利用者が
    /// 承認済みのもの(検証待ちの隔離グループ)も、後で有効化する予約として数える。
    fn counts_toward_promote_limits(&self, id: &[u8; 32]) -> bool {
        !self.unassociated_groups.contains_key(id)
            || self
                .groups
                .get(id)
                .is_some_and(|g| g.is_quarantine_accepted())
    }

    /// 通常参加枠の上限を検査する(昇格・隔離承認の前に呼ぶ)。
    fn ensure_promote_limits(&self, group: &[u8; 32]) -> ClientResult<()> {
        let Some(gs) = self.groups.get(group) else {
            return Err(ClientError::Verification);
        };
        let creator = gs.creator;
        let from_creator = self
            .groups
            .iter()
            .filter(|(id, g)| {
                *id != group && self.counts_toward_promote_limits(id) && g.creator == creator
            })
            .count();
        if from_creator >= Self::MAX_GROUPS_PER_CREATOR {
            return Err(ClientError::Verification);
        }
        let own = self.account().account_id();
        let joined = self
            .groups
            .iter()
            .filter(|(id, g)| {
                *id != group && self.counts_toward_promote_limits(id) && g.creator != own
            })
            .count();
        if joined >= Self::MAX_GROUPS {
            return Err(ClientError::Verification);
        }
        Ok(())
    }

    /// 検証済みの招待グループを通常の参加枠へ昇格させ、通常グループとして
    /// 有効化する。呼び出し側は招待者のアカウントと端末鍵が検証済みである
    /// ことを確かめること(未関連付けのままでは呼ばない)。
    pub fn promote_group_invite(&mut self, group: &[u8; 32]) -> ClientResult<PromoteGroupOutcome> {
        if !self.groups.contains_key(group) {
            self.unassociated_groups.remove(group);
            return Ok(PromoteGroupOutcome::Unchanged);
        }
        let was_unassociated = self.unassociated_groups.contains_key(group);
        let was_quarantined = self
            .groups
            .get(group)
            .is_some_and(|g| g.is_quarantined());
        if !was_unassociated && !was_quarantined {
            return Ok(PromoteGroupOutcome::Unchanged);
        }
        if was_unassociated {
            self.ensure_promote_limits(group)?;
            self.unassociated_groups.remove(group);
        }
        let removed = match self.groups.get_mut(group) {
            Some(gs) => gs.mark_creator_verified(),
            None => false,
        };
        if removed {
            // 隔離中に作成者が自分を名簿から外していた場合は、検証後の
            // 再生結果に従って状態を破棄し、再参加を防ぐ墓標を残す。
            if let Some(gs) = self.groups.remove(group) {
                self.unassociated_groups.remove(group);
                self.add_group_tombstone(*group, gs.creator, gs.epoch);
            }
            return Ok(PromoteGroupOutcome::Removed);
        }
        Ok(PromoteGroupOutcome::Activated)
    }

    /// 未検証の招待を、検証が完了するまで隔離したまま利用者が承認したことを
    /// 記録する。名簿・シード配布・送受信は検証まで行わない。
    pub fn accept_group_invite_quarantined(&mut self, group: &[u8; 32]) -> ClientResult<bool> {
        if !self.groups.contains_key(group) {
            return Ok(false);
        }
        if !self.group_is_quarantined(group) {
            return Ok(false);
        }
        if self.unassociated_groups.contains_key(group) {
            // 承認済みの隔離グループも通常枠の予約として数えるため、
            // 検証前に承認だけを重ねて上限超過させられない。
            self.ensure_promote_limits(group)?;
        }
        if let Some(gs) = self.groups.get_mut(group) {
            // 未検証の招待者を信用しない: 承認後は検証が済むまで
            // 作成者権限・名簿更新・送受信をすべて隔離する。
            gs.mark_creator_unverified();
            gs.set_quarantine_accepted(true);
        }
        Ok(true)
    }

    /// 承認済みの隔離グループを、招待者の検証が完了したので有効化する。
    /// 未承認なら何もしない。
    pub fn activate_accepted_verified_invite(
        &mut self,
        group: &[u8; 32],
    ) -> ClientResult<PromoteGroupOutcome> {
        let accepted = self
            .groups
            .get(group)
            .is_some_and(|g| g.is_quarantine_accepted());
        if !accepted {
            return Ok(PromoteGroupOutcome::Unchanged);
        }
        self.promote_group_invite(group)
    }

    /// 未関連付け招待グループを墓標を残さずに破棄する(dm_open=false で拒否したとき用)。
    pub fn drop_unassociated_group(&mut self, group: &[u8; 32]) -> bool {
        if self.unassociated_groups.remove(group).is_some() {
            self.groups.remove(group);
            true
        } else {
            false
        }
    }

    /// 明示的退出(`leave_group`)による墓標を記録する(FIFO、相手起点の追放枠と分離)。
    pub(crate) fn add_left_group_tombstone(&mut self, gid: [u8; 32], creator: AccountId, epoch: u64) {
        if self.group_tombstones.remove(&gid).is_some() {
            self.group_tombstone_order.retain(|g| *g != gid);
        }
        if let Some(entry) = self.left_group_tombstones.get_mut(&gid) {
            entry.1 = entry.1.max(epoch);
            return;
        }
        while self.left_group_tombstones.len() >= Self::MAX_GROUP_TOMBSTONES {
            if let Some(victim) = self.left_group_tombstone_order.pop_front() {
                self.left_group_tombstones.remove(&victim);
            } else {
                break;
            }
        }
        self.left_group_tombstones.insert(gid, (creator, epoch));
        self.left_group_tombstone_order.push_back(gid);
    }

    /// 追放(`Removed`)由来の墓標を記録する。
    /// 同一作成者が上限を超えたらその作成者の最古墓標から捨て、
    /// 全体上限超過時はローカル登録順の FIFO で古いものから捨てる。
    /// 明示的退出枠(`left_group_tombstones`)は決して追い出さない。
    pub(crate) fn add_group_tombstone(&mut self, gid: [u8; 32], creator: AccountId, epoch: u64) {
        if let Some(entry) = self.left_group_tombstones.get_mut(&gid) {
            entry.1 = entry.1.max(epoch);
            return;
        }
        if let Some(entry) = self.group_tombstones.get_mut(&gid) {
            entry.1 = entry.1.max(epoch);
            return;
        }
        let creator_count = self
            .group_tombstones
            .values()
            .filter(|(c, _)| *c == creator)
            .count();
        if creator_count >= Self::MAX_REMOVED_TOMBSTONES_PER_CREATOR {
            if let Some(pos) = self
                .group_tombstone_order
                .iter()
                .position(|id| self.group_tombstones.get(id).is_some_and(|(c, _)| *c == creator))
            {
                if let Some(victim) = self.group_tombstone_order.remove(pos) {
                    self.group_tombstones.remove(&victim);
                }
            }
        }
        while self.group_tombstones.len() >= Self::MAX_GROUP_TOMBSTONES {
            if let Some(victim) = self.group_tombstone_order.pop_front() {
                self.group_tombstones.remove(&victim);
            } else {
                break;
            }
        }
        self.group_tombstones.insert(gid, (creator, epoch));
        self.group_tombstone_order.push_back(gid);
    }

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

    /// 解散用の署名済み配布を作る(作成者のみ・状態は変更しない)。
    /// 全メンバー宛てで共通の 1 つの署名済みバイト列になり、未達分の再送にも
    /// 同じものを使える。外側の 1 対 1 暗号化は送るたびに行う。
    pub fn prepare_group_dissolve(&self, group: &[u8; 32]) -> ClientResult<Vec<u8>> {
        if self.group_is_quarantined(group) {
            return Err(ClientError::Verification);
        }
        let gs = self.groups.get(group).ok_or(ClientError::Verification)?;
        let dist = gs
            .dissolve_distribution()
            .map_err(|_| ClientError::Verification)?;
        let signed = dist
            .encode_signed(self.account().device().signing_key())
            .map_err(|_| ClientError::Verification)?;
        Ok(signed.to_vec())
    }

    /// 署名済みのグループ制御ペイロード(解散配布の再送など)を外側の 1 対 1
    /// チャネルで暗号化する。
    pub fn send_signed_group_control(
        &mut self,
        peer: &PeerDevice,
        signed: &[u8],
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        // 隔離中(招待者の検証待ち)のグループへ署名済み制御(解散配布など)を
        // 送らない。ペイロードから対象グループを解決し、隔離中なら拒否する。
        if let Ok((_, _, gid)) = DistributionMessage::peek_sender(signed) {
            if self.group_is_quarantined(&gid) {
                return Err(ClientError::Verification);
            }
        }
        self.send_control_payload(peer, signed.to_vec(), true, now)
    }

    /// グループにメンバーを追加する(作成者のみ)。
    pub fn group_add_member(
        &mut self,
        group: &[u8; 32],
        entry: MemberEntry,
    ) -> ClientResult<()> {
        if self.group_is_quarantined(group) {
            return Err(ClientError::Verification);
        }
        let gs = self
            .groups
            .get_mut(group)
            .ok_or(ClientError::Verification)?;
        gs.add_member(entry).map_err(|_| ClientError::Verification)?;
        Ok(())
    }

    /// グループにメンバーを原子バッチで追加する(作成者のみ)。
    /// いずれかの検証・容量に失敗した場合は 1 件も名簿を変更しない。
    pub fn group_add_members(
        &mut self,
        group: &[u8; 32],
        entries: &[MemberEntry],
    ) -> ClientResult<usize> {
        if self.group_is_quarantined(group) {
            return Err(ClientError::Verification);
        }
        let gs = self
            .groups
            .get_mut(group)
            .ok_or(ClientError::Verification)?;
        gs.add_members(entries)
            .map_err(|_| ClientError::Verification)
    }

    /// グループからメンバーを削除する(作成者のみ)。
    pub fn group_remove_member(
        &mut self,
        group: &[u8; 32],
        account: &AccountId,
        device: &DeviceId,
    ) -> ClientResult<()> {
        if self.group_is_quarantined(group) {
            return Err(ClientError::Verification);
        }
        let gs = self
            .groups
            .get_mut(group)
            .ok_or(ClientError::Verification)?;
        gs.remove_member(account, device)
            .map_err(|_| ClientError::Verification)?;
        Ok(())
    }

    /// 参加中のグループ ID 一覧(ソート済み)。
    pub fn group_ids(&self) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = self.groups.keys().copied().collect();
        out.sort();
        out
    }

    /// グループの作成者アカウント ID(未参加なら None)。
    pub fn group_creator(&self, group: &[u8; 32]) -> Option<AccountId> {
        self.groups.get(group).map(|g| g.creator)
    }

    /// グループの作成者か(招待/除去の権限を持つ)。
    /// 未関連付けセッション由来の未承認招待は作成者扱いしない。
    pub fn is_group_creator(&self, group: &[u8; 32]) -> bool {
        !self.group_is_quarantined(group)
            && self
                .groups
                .get(group)
                .map(|g| g.creator == self.account().account_id())
                .unwrap_or(false)
    }

    /// グループの現在エポック(未参加なら None)。
    pub fn group_epoch(&self, group: &[u8; 32]) -> Option<u64> {
        self.groups.get(group).map(|g| g.epoch)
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
        if self.group_is_quarantined(group) {
            return Err(ClientError::Verification);
        }
        let dist = {
            let gs = self
                .groups
                .get(group)
                .ok_or(ClientError::Verification)?;
            if roster_only {
                // 名簿の権威は作成者だけ。非作成者が名簿載せの配布を生成すると、
                // 招待より先に届いた受信者を偽の作成者へ参加させられる。
                if !gs.is_own_creator() {
                    return Err(ClientError::Verification);
                }
                gs.roster_update_distribution()
            } else {
                gs.distribution_for_self()
            }
        };
        let signed = dist
            .encode_signed(self.account().device().signing_key())
            .map_err(|_| ClientError::Verification)?;
        self.send_control_payload(peer, signed.to_vec(), true, now)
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
        // 制御ペイロード(配布シードを含む)を余計に複製しない。
        let (group_control, group_payload) = if is_control {
            (Some(payload), None)
        } else {
            (None, Some(payload))
        };
        let content = MessageContent {
            msg_id: random_bytes(),
            seq,
            created_at: now,
            body: String::new(),
            expire_after_secs: None,
            view_once: false,
            revoke_envelope: None,
            group_control,
            group_payload,
            app: None,
        };
        self.send_content(peer, content)
    }

    /// グループメッセージを Sender Keys で 1 回だけ暗号化する。
    ///
    /// 返り値のペイロードは全メンバー共通。`send_group_payload` で
    /// メンバーごとの 1対1 チャネルに包んで配送する。
    pub fn group_encrypt(&mut self, group: &[u8; 32], plaintext: &[u8]) -> ClientResult<Vec<u8>> {
        // 未関連付け招待は GroupSession 側の creator_verified が立っていても
        // Client の隔離状態で送信を禁じる(有効化前の暗号化を許さない)。
        if self.group_is_quarantined(group) {
            return Err(ClientError::Verification);
        }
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
        // ペイロードから対象グループを解決し、隔離中なら配送しない。
        // 壊れたペイロードも送っても復号されないため拒否する。
        let msg =
            kamelio_group::GroupMessage::decode(&payload).map_err(|_| ClientError::Verification)?;
        if self.group_is_quarantined(&msg.group_id) {
            return Err(ClientError::Verification);
        }
        self.send_control_payload(peer, payload, false, now)
    }

    /// セッション束縛から送信者を内部解決して制御メッセージを処理する。
    ///
    /// `peer_key` は `receive` が返す `Received.peer_key`。
    /// sender_account は端末リスト検証後のセッション対応から、
    /// sender_vk は KIKA トランスクリプト署名で検証済みのセッション束縛鍵
    /// から解決する。アプリケーションがヒントを取り違える余地を構造的に
    /// 排除するため、制御メッセージの処理は可能な限りこちらを使うこと。
    ///
    /// 解決できない場合は `GroupEvent::Error`:
    /// - アカウント未確定(端末リスト検証・ associate がまだ)
    /// - セッション鍵の束縛がない(自分が開始側のセッションなど。
    ///   この場合は `bind_session_peer_vk` で端末リスト検証済みの鍵を
    ///   束縛するか、ヒント経路の `handle_group_control` を使う)
    pub fn handle_group_control_for_session(
        &mut self,
        peer_key: &[u8; 32],
        signed_distribution: &[u8],
    ) -> GroupEvent {
        let (account, unassociated) = match self.session_account(peer_key) {
            Some(a) => (a, false),
            None => {
                // 未関連付けのセッション(まだ返信していない相手)でも配布を処理する。
                // 関連付けは「チャネル相手のアカウント」との一致を確かめるだけで、
                // 新規招待の署名検証と作成者鍵の束縛は KIKA で認証済みのチャネル鍵に
                // 対して行うため、この経路で署名の確かさは変わらない。既知グループでは
                // 名簿登録の鍵だけを受理するので、成り済ましの配布はいずれにせよ効かない。
                // 名乗ったアカウントが本物かどうか(端末リストとの照合)はアプリ側の
                // 検証に委ね、枠は通常枠と隔離した未関連付け枠で制限する。
                match DistributionMessage::peek_sender(signed_distribution) {
                    Ok((sender, _, _)) => (sender, true),
                    Err(_) => {
                        return GroupEvent::Error {
                            group_id: None,
                            reason: "malformed distribution".into(),
                        }
                    }
                }
            }
        };
        let vk_bytes = match self.session_peer_vk(peer_key) {
            Some(v) => v,
            None => {
                return GroupEvent::Error {
                    group_id: None,
                    reason: "no verified session key binding".into(),
                }
            }
        };
        let vk = match kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&vk_bytes) {
            Ok(v) => v,
            Err(_) => {
                return GroupEvent::Error {
                    group_id: None,
                    reason: "malformed bound vk".into(),
                }
            }
        };
        self.handle_group_control_inner(signed_distribution, &account, &vk, unassociated)
    }

    /// 開始側セッションの相手検証鍵を束縛する。
    ///
    /// KIKA の開始側は応答側の鍵をトランスクリプトから直接は得られない
    /// (相手の鍵はプレキー束の検証で確認済みのはずなので、その鍵を
    /// アプリケーションが束縛する)。束縛により開始側セッションでも
    /// `handle_group_control_for_session` が利用可能になる。
    ///
    /// 渡す鍵は必ず端末リスト(§17)検証済みのものにすること。
    /// 未検証の鍵の束縛は検証の意味を失わせる。
    pub fn bind_session_peer_vk(
        &mut self,
        peer_key: &[u8; 32],
        vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) {
        self.insert_session_vk(*peer_key, vk.to_bytes());
    }

    /// 受信した制御メッセージを処理する。
    ///
    /// 検証鍵の選択は 2 段階:
    /// - 既知グループで送信者が名簿にいる: 名簿の鍵(正しい権威)
    /// - それ以外(初期招待): sender_vk(1対1 チャネルの束縛が根拠)
    ///
    /// さらに常に、配布の自称 sender がチャネル相手(sender_account)と
    /// 一致することを要求する。v1 では配布はリレーされず常に署名者本人
    /// から直接届くため、不一致はなりすましか転送攻撃である。
    /// 招待経路では加えて、名簿上の作成者エントリの鍵がチャネル相手の
    /// 鍵と一致することを要求する(他者名義の招待状の偽造を防ぐ)。
    pub fn handle_group_control(
        &mut self,
        signed_distribution: &[u8],
        sender_account: &AccountId,
        sender_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> GroupEvent {
        self.handle_group_control_inner(signed_distribution, sender_account, sender_vk, false)
    }

    fn handle_group_control_inner(
        &mut self,
        signed_distribution: &[u8],
        sender_account: &AccountId,
        sender_vk: &kamelio_core::hybrid::HybridVerifyingKey,
        unassociated: bool,
    ) -> GroupEvent {
        // まず署名を検証せずに送信者情報だけを覗き見し、検証鍵を決める。
        let (sender, device, gid) = match DistributionMessage::peek_sender(signed_distribution) {
            Ok(t) => t,
            Err(_) => {
                return GroupEvent::Error {
                    group_id: None,
                    reason: "malformed distribution".into(),
                }
            }
        };
        // チャネル相手と自称送信者の一致を常に要求。
        if &sender != sender_account {
            return GroupEvent::Error {
                group_id: Some(gid),
                reason: "sender/channel account mismatch".into(),
            };
        }
        // 既知グループと新規招待で経路を明確に分離する。
        // 既知グループでは現行名簿に登録された送信端末の鍵のみを受理し、
        // チャネル鍵へのフォールバックは行わない(非メンバー端末・追放済み端末による
        // 名簿乗っ取りや偽 RosterUpdated 発火を防ぐ)。
        if self.groups.contains_key(&gid) {
            let Some(roster_vk_bytes) = self
                .groups
                .get(&gid)
                .and_then(|gs| gs.member_vk(&sender, &device))
            else {
                return GroupEvent::Error {
                    group_id: Some(gid),
                    reason: "sender device not in roster".into(),
                };
            };
            if roster_vk_bytes != sender_vk.to_bytes() {
                return GroupEvent::Error {
                    group_id: Some(gid),
                    reason: "sender key mismatch with roster".into(),
                };
            }
            let vk = match kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&roster_vk_bytes) {
                Ok(v) => v,
                Err(_) => {
                    return GroupEvent::Error {
                        group_id: Some(gid),
                        reason: "malformed roster vk".into(),
                    }
                }
            };
            let dist = match DistributionMessage::decode_signed(signed_distribution, &vk) {
                Ok(d) => d,
                Err(_) => {
                    return GroupEvent::Error {
                        group_id: Some(gid),
                        reason: "bad distribution signature".into(),
                    }
                }
            };
            let epoch = dist.epoch;
            let applied = {
                let gs = match self.groups.get_mut(&gid) {
                    Some(g) => g,
                    None => {
                        return GroupEvent::Error {
                            group_id: Some(gid),
                            reason: "group disappeared".into(),
                        }
                    }
                };
                gs.apply_distribution_detailed(&dist)
            };
            return match applied {
                Ok(result) if result.removed_self.is_some() => {
                    // 追放されたグループの状態は以後使えないので破棄する
                    // (グループ数上限の枠を解放する)。墓標を残し、追放前の
                    // 配布が遅れて届いても再参加させない。
                    if let Some(gs) = self.groups.remove(&gid) {
                        self.unassociated_groups.remove(&gid);
                        self.add_group_tombstone(gid, gs.creator, gs.epoch);
                    }
                    GroupEvent::Removed { group_id: gid }
                }
                Ok(result) if result.roster_updated => GroupEvent::RosterUpdated {
                    group_id: gid,
                    epoch,
                },
                Ok(_) => GroupEvent::SeedInstalled {
                    group_id: gid,
                    epoch,
                },
                Err(e) => GroupEvent::Error {
                    group_id: Some(gid),
                    reason: format!("{e:?}"),
                },
            };
        }

        // 新規招待経路: チャネル相手の鍵で署名検証し、名簿内の作成者エントリと束縛する。
        let dist = match DistributionMessage::decode_signed(signed_distribution, sender_vk) {
            Ok(d) => d,
            Err(_) => {
                return GroupEvent::Error {
                    group_id: Some(gid),
                    reason: "bad distribution signature".into(),
                }
            }
        };
        let bound = dist.roster.iter().any(|m| {
            m.account == dist.sender
                && m.device == dist.sender_device
                && m.device_vk == sender_vk.to_bytes()
        });
        if !bound {
            return GroupEvent::Error {
                group_id: Some(gid),
                reason: "creator key not bound to channel".into(),
            };
        }
        // 追放・退出済みのグループ: エポックにかかわらず自動では再参加しない
        // (作成者がエポックを進めて再招待し、枠を埋め直すのを防ぐ)。再参加には
        // アプリケーションが `forget_group_tombstone` で明示的に同意する。
        if self.is_group_tombstoned(&gid) {
            return GroupEvent::Error {
                group_id: Some(gid),
                reason: "group was left or removed".into(),
            };
        }
        let unassoc_tag = if unassociated {
            let tag = unassociated_vk_tag(&sender_vk.to_bytes());
            // 未関連付けセッションは自称 AccountId を信頼せず、KIKA で束縛した
            // チャネル検証鍵単位の独立枠で制限する。正規の参加枠や他アカウントの
            // 作成者枠を枯渇・妨害できないようにする。
            let from_vk = self
                .unassociated_groups
                .values()
                .filter(|t| **t == tag)
                .count();
            if from_vk >= Self::MAX_UNASSOCIATED_GROUPS_PER_VK {
                return GroupEvent::Error {
                    group_id: Some(gid),
                    reason: "too many unassociated groups from this sender".into(),
                };
            }
            if self.unassociated_groups.len() >= Self::MAX_UNASSOCIATED_GROUPS {
                return GroupEvent::Error {
                    group_id: Some(gid),
                    reason: "unassociated group capacity reached".into(),
                };
            }
            Some(tag)
        } else {
            // 1 人の作成者が招待で占有できる枠を制限する(悪意ある連絡先による枯渇対策)。
            // 未関連付け枠のグループは通常枠に数えない(見知らぬ相手の偽装で正規の招待を塞がない)。
            let from_creator = self
                .groups
                .iter()
                .filter(|(id, g)| !self.unassociated_groups.contains_key(*id) && g.creator == dist.sender)
                .count();
            if from_creator >= Self::MAX_GROUPS_PER_CREATOR {
                return GroupEvent::Error {
                    group_id: Some(gid),
                    reason: "too many groups from this creator".into(),
                };
            }
            // 未知グループ: 招待として参加。参加数は上限つき(関連付け済みの
            // 相手でも、招待の大量送付で状態を肥大させられないように)。
            // 上限は招待で参加したグループ(自分が作成者でないもの)だけを数える。
            let own = self.account().account_id();
            let joined = self
                .groups
                .iter()
                .filter(|(id, g)| !self.unassociated_groups.contains_key(*id) && g.creator != own)
                .count();
            if joined >= Self::MAX_GROUPS {
                return GroupEvent::Error {
                    group_id: Some(gid),
                    reason: "group capacity reached".into(),
                };
            }
            None
        };
        match GroupSession::join(
            &dist,
            self.account().account_id(),
            self.account().device().device_id(),
        ) {
            Ok(gs) => {
                if let Some(tag) = unassoc_tag {
                    // 未関連付けセッションの送信者アカウントはまだ端末リストで
                    // 確かめていない。承認されるまでは未関連付け枠で隔離し、
                    // 未検証のまま承認された時点で GroupSession 側も隔離する
                    // (承認前の名簿更新は招待の一部として受理する — 承認後に
                    // 成り済ましの作成者が名簿・エポックを書き換えるのを防ぐ)。
                    self.unassociated_groups.insert(gid, tag);
                }
                self.groups.insert(gid, gs);
                GroupEvent::Invited {
                    group_id: gid,
                    inviter: dist.sender,
                }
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
        if self.group_is_quarantined(&gid) {
            return GroupEvent::Error {
                group_id: Some(gid),
                reason: "group inviter not verified".into(),
            };
        }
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

/// 未関連付けセッションの検証鍵を、アカウント ID 空間と絶対に衝突しない 32B タグに変換する。
fn unassociated_vk_tag(vk_bytes: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(22 + vk_bytes.len());
    buf.extend_from_slice(b"kamelio-unassoc-group:");
    buf.extend_from_slice(vk_bytes);
    kamelio_crypto::hash::sha256(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kamelio_core::account::Account;

    fn peer_of(c: &mut Client) -> PeerDevice {
        let bundle = c.issue_bundle(1, 1000, 99999).unwrap();
        PeerDevice {
            account: c.account().account_id(),
            device_id: c.account().device().device_id(),
            ikx_public: c.account().device().ikx_secret().public_key(),
            bundle,
        }
    }

    /// 未関連付けセッションから届いた成り済ましの招待(被害者の連絡先アカウントを
    /// 名乗り、攻撃者の端末鍵を名簿の「作成者」欄に載せる)を承認しても、検証が
    /// 済むまで作成者の名簿更新・なりすまし発言・自分のシード配布を許さない。
    #[test]
    fn unassociated_spoofed_creator_cannot_rewrite_roster_or_impersonate_before_verification() {
        let victim_acc = Account::create(1000).unwrap().account;
        let mut victim = Client::new(victim_acc, 5, 5);
        let alice = Account::create(1000).unwrap().account;
        let alice_id = alice.account_id();
        let eve_acc = Account::create(1000).unwrap().account;
        let mut eve = Client::new(eve_acc, 5, 5);
        let eve_peer = peer_of(&mut eve);
        let victim_peer = peer_of(&mut victim);

        // Eve から Victim へ未関連付けセッションを確立する。
        let blob = eve.send_text(&victim_peer, "hi", 1500).unwrap();
        let events = victim.receive(&blob, 1501).unwrap();
        let peer_key = events[0].peer_key;

        // Eve は自分を被害者の連絡先アカウント(alice_id)の端末として名簿に載せ、
        // 自分自身の鍵で正しく署名した招待を作る。
        let mut evil_gs = GroupSession::create(
            alice_id,
            eve.account().device().device_id(),
            &eve.account().device().verifying_key().to_bytes(),
        );
        evil_gs.add_member(victim.member_entry()).unwrap();
        let gid = evil_gs.group_id;
        let invite = evil_gs
            .distribution_for_self()
            .encode_signed(eve.account().device().signing_key())
            .unwrap();
        let ev = victim.handle_group_control_for_session(&peer_key, &invite);
        assert!(
            matches!(ev, GroupEvent::Invited { group_id, inviter } if group_id == gid && inviter == alice_id),
            "{ev:?}"
        );
        assert!(victim.group_is_quarantined(&gid));
        assert!(!victim.is_group_creator(&gid));

        // 未関連付け招待は GroupSession::join 上 creator_verified=true でも、
        // Client の隔離状態により承認・検証前は暗号化・配送・名簿変更・解散・
        // 制御送信・シード配布のすべてを拒否する。
        let probe_keys = kamelio_core::keys::DeviceKeys::generate(1000).public_keys();
        let probe_entry = MemberEntry {
            account: [7u8; 32],
            device: probe_keys.device_id(),
            device_vk: probe_keys.verify.to_bytes(),
        };
        assert!(matches!(
            victim.group_encrypt(&gid, b"before verify"),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            victim.prepare_group_dissolve(&gid),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            victim.group_add_member(&gid, probe_entry.clone()),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            victim.group_add_members(&gid, std::slice::from_ref(&probe_entry)),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            victim.group_remove_member(
                &gid,
                &eve.account().account_id(),
                &eve.account().device().device_id(),
            ),
            Err(ClientError::Verification)
        ));
        let pre_payload = evil_gs
            .encrypt(b"pre", eve.account().device().signing_key())
            .unwrap();
        assert!(matches!(
            victim.send_group_payload(&eve_peer, pre_payload, 1550),
            Err(ClientError::Verification)
        ));
        let dissolve = evil_gs
            .dissolve_distribution()
            .unwrap()
            .encode_signed(eve.account().device().signing_key())
            .unwrap();
        assert!(matches!(
            victim.send_signed_group_control(&eve_peer, &dissolve, 1550),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            victim.send_group_distribution(&eve_peer, &gid, false, 1550),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            victim.send_group_distribution(&eve_peer, &gid, true, 1550),
            Err(ClientError::Verification)
        ));

        // 検証前(承認前)から攻撃者が「Alice の端末」として発言しても被害者へ届かない。
        let impersonation = evil_gs
            .encrypt(b"i am alice", eve.account().device().signing_key())
            .unwrap();
        let ev = victim.handle_group_payload(&impersonation);
        assert!(matches!(ev, GroupEvent::Error { .. }), "{ev:?}");

        // 利用者が警告を承知で承認しても、検証までは隔離を維持する。
        assert!(victim.accept_group_invite_quarantined(&gid).unwrap());
        assert!(victim.group_is_quarantined(&gid));
        assert!(matches!(
            victim.group_encrypt(&gid, b"after accept"),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            victim.prepare_group_dissolve(&gid),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            victim.group_add_member(&gid, probe_entry.clone()),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            victim.group_remove_member(
                &gid,
                &eve.account().account_id(),
                &eve.account().device().device_id(),
            ),
            Err(ClientError::Verification)
        ));

        // 検証前に自分のシードを配布できない。
        assert!(victim
            .send_group_distribution(&eve_peer, &gid, false, 1600)
            .is_err());

        // 承認後も検証前なら攻撃者の発言は被害者へ届かない。
        let ev = victim.handle_group_payload(&impersonation);
        assert!(matches!(ev, GroupEvent::Error { .. }), "{ev:?}");

        // 検証前に攻撃者がエポックを進めて名簿を書き換えようとしても拒否される。
        let epoch_before = evil_gs.epoch;
        let extra = kamelio_core::keys::DeviceKeys::generate(1000).public_keys();
        evil_gs
            .add_member(MemberEntry {
                account: [9u8; 32],
                device: extra.device_id(),
                device_vk: extra.verify.to_bytes(),
            })
            .unwrap();
        assert!(evil_gs.epoch > epoch_before);
        let rewrite = evil_gs
            .distribution_for_self()
            .encode_signed(eve.account().device().signing_key())
            .unwrap();
        let ev = victim.handle_group_control_for_session(&peer_key, &rewrite);
        assert!(matches!(ev, GroupEvent::Error { .. }), "{ev:?}");
        assert_eq!(victim.group_epoch(&gid), Some(epoch_before));
        assert!(victim
            .group_members(&gid)
            .iter()
            .all(|m| m.account != [9u8; 32]));
    }

    fn spoofed_invites_from_device(
        victim: &mut Client,
        attacker: &mut Client,
        claimed_creator: AccountId,
        count: usize,
    ) -> Vec<[u8; 32]> {
        victim.ensure_prekey_stock(20, 20).unwrap();
        let victim_peer = peer_of(victim);
        let blob = attacker.send_text(&victim_peer, "hi", 1500).unwrap();
        let events = victim.receive(&blob, 1501).unwrap();
        let peer_key = events[0].peer_key;
        let mut gids = Vec::new();
        for i in 0..count {
            let mut gs = GroupSession::create(
                claimed_creator,
                attacker.account().device().device_id(),
                &attacker.account().device().verifying_key().to_bytes(),
            );
            gs.add_member(victim.member_entry()).unwrap();
            let invite = gs
                .distribution_for_self()
                .encode_signed(attacker.account().device().signing_key())
                .unwrap();
            let ev = victim.handle_group_control_for_session(&peer_key, &invite);
            match ev {
                GroupEvent::Invited { group_id, .. } => gids.push(group_id),
                other => panic!("invite {i} failed: {other:?}"),
            }
        }
        gids
    }

    /// 承認済みの隔離招待は通常枠の容量を予約するため、同じ作成者からの
    /// 承認を上限(MAX_GROUPS_PER_CREATOR)を超えて重ねられない。
    #[test]
    fn accepted_quarantined_invites_count_toward_creator_limit() {
        let victim_acc = Account::create(1000).unwrap().account;
        let mut victim = Client::new(victim_acc, 5, 5);
        let claimed_creator = Account::create(1000).unwrap().account.account_id();
        let mut gids = Vec::new();
        for _ in 0..3 {
            let mut attacker = Client::new(Account::create(1000).unwrap().account, 5, 5);
            gids.extend(spoofed_invites_from_device(
                &mut victim,
                &mut attacker,
                claimed_creator,
                2,
            ));
        }
        assert_eq!(gids.len(), 6);
        for gid in gids.iter().take(Client::MAX_GROUPS_PER_CREATOR) {
            assert!(victim.accept_group_invite_quarantined(gid).unwrap());
            assert!(victim.group_is_quarantined(gid));
            assert!(victim.group_is_quarantine_accepted(gid));
        }
        for gid in gids.iter().skip(Client::MAX_GROUPS_PER_CREATOR) {
            assert!(matches!(
                victim.accept_group_invite_quarantined(gid),
                Err(ClientError::Verification)
            ));
            assert!(!victim.group_is_quarantine_accepted(gid));
        }
    }

    /// 隔離中に届いた作成者の名簿更新・シード配布は、検証前は状態に適用せず
    /// 保留し、有効化時に再生して新しいエポックで参加側のシード配布が通る。
    #[test]
    fn quarantined_invite_replays_creator_updates_on_activation_and_accepts_seed() {
        let alice_acc = Account::create(1000).unwrap().account;
        let bob_acc = Account::create(1000).unwrap().account;
        let mut alice = Client::new(alice_acc, 5, 5);
        let mut bob = Client::new(bob_acc, 5, 5);
        let alice_peer = peer_of(&mut alice);
        let bob_peer = peer_of(&mut bob);

        let hi = alice.send_text(&bob_peer, "hi", 1500).unwrap();
        let events = bob.receive(&hi, 1501).unwrap();
        let peer_key = events[0].peer_key;
        let gid = alice.create_group();
        alice.group_add_member(&gid, bob.member_entry()).unwrap();
        let blob = alice
            .send_group_distribution(&bob_peer, &gid, false, 1600)
            .unwrap();
        let events = bob.receive(&blob, 1601).unwrap();
        let ctl = events
            .iter()
            .find_map(|e| e.message.content.group_control.clone())
            .unwrap();
        assert!(matches!(
            bob.handle_group_control_for_session(&peer_key, &ctl),
            GroupEvent::Invited { .. }
        ));
        bob.accept_group_invite_quarantined(&gid).unwrap();
        let epoch_before = bob.group_epoch(&gid).unwrap();
        assert_eq!(bob.group_members(&gid).len(), 2);

        // 検証待ちの間に作成者がメンバー追加(エポック前進)と新シードを配る。
        let extra = kamelio_core::keys::DeviceKeys::generate(1000).public_keys();
        alice
            .group_add_member(
                &gid,
                MemberEntry {
                    account: [9u8; 32],
                    device: extra.device_id(),
                    device_vk: extra.verify.to_bytes(),
                },
            )
            .unwrap();
        let roster_blob = alice
            .send_group_distribution(&bob_peer, &gid, true, 1700)
            .unwrap();
        let events = bob.receive(&roster_blob, 1701).unwrap();
        let ctl = events
            .iter()
            .find_map(|e| e.message.content.group_control.clone())
            .unwrap();
        assert!(matches!(
            bob.handle_group_control_for_session(&peer_key, &ctl),
            GroupEvent::Error { .. }
        ));
        let seed_blob = alice
            .send_group_distribution(&bob_peer, &gid, false, 1710)
            .unwrap();
        let events = bob.receive(&seed_blob, 1711).unwrap();
        let ctl = events
            .iter()
            .find_map(|e| e.message.content.group_control.clone())
            .unwrap();
        assert!(matches!(
            bob.handle_group_control_for_session(&peer_key, &ctl),
            GroupEvent::Error { .. }
        ));
        // 検証前は古いエポック・名簿のまま。
        assert_eq!(bob.group_epoch(&gid), Some(epoch_before));
        assert_eq!(bob.group_members(&gid).len(), 2);

        // 検証・有効化で保留分が再生され、最新のエポック・名簿になる。
        assert_eq!(
            bob.activate_accepted_verified_invite(&gid).unwrap(),
            PromoteGroupOutcome::Activated
        );
        assert!(!bob.group_is_quarantined(&gid));
        assert_eq!(bob.group_epoch(&gid), Some(epoch_before + 1));
        assert_eq!(bob.group_members(&gid).len(), 3);

        // 新しいエポックで参加側が配るシードは作成者に受理される。
        let seed_to_alice = bob
            .send_group_distribution(&alice_peer, &gid, false, 1800)
            .unwrap();
        let events = alice.receive(&seed_to_alice, 1801).unwrap();
        let ctl = events
            .iter()
            .find_map(|e| e.message.content.group_control.clone())
            .unwrap();
        let ev = alice.handle_group_control(
            &ctl,
            &bob.account().account_id(),
            &bob.account().device().verifying_key(),
        );
        assert!(
            matches!(ev, GroupEvent::SeedInstalled { group_id, .. } if group_id == gid),
            "{ev:?}"
        );
        let payload = alice.group_encrypt(&gid, b"after verify").unwrap();
        let msg_blob = alice
            .send_group_payload(&bob_peer, payload, 1810)
            .unwrap();
        let events = bob.receive(&msg_blob, 1811).unwrap();
        let pay = events
            .iter()
            .find_map(|e| e.message.content.group_payload.clone())
            .unwrap();
        let ev = bob.handle_group_payload(&pay);
        assert!(
            matches!(&ev, GroupEvent::Message { body, .. } if body.as_slice() == b"after verify"),
            "{ev:?}"
        );
    }

    /// 正規の未関連付け招待は、検証を経て有効化されれば通常どおり動く。
    #[test]
    fn verified_unassociated_inviter_activates_and_works_normally() {
        let alice_acc = Account::create(1000).unwrap().account;
        let bob_acc = Account::create(1000).unwrap().account;
        let mut alice = Client::new(alice_acc, 5, 5);
        let mut bob = Client::new(bob_acc, 5, 5);
        let alice_peer = peer_of(&mut alice);
        let bob_peer = peer_of(&mut bob);

        // 未関連付けセッションで招待が届く。
        let hi = alice.send_text(&bob_peer, "hi", 1500).unwrap();
        let events = bob.receive(&hi, 1501).unwrap();
        let peer_key = events[0].peer_key;
        let gid = alice.create_group();
        alice.group_add_member(&gid, bob.member_entry()).unwrap();
        let blob = alice
            .send_group_distribution(&bob_peer, &gid, false, 1600)
            .unwrap();
        let events = bob.receive(&blob, 1601).unwrap();
        let ctl = events
            .iter()
            .find_map(|e| e.message.content.group_control.clone())
            .unwrap();
        let ev = bob.handle_group_control_for_session(&peer_key, &ctl);
        assert!(matches!(ev, GroupEvent::Invited { .. }), "{ev:?}");
        assert!(bob.group_is_quarantined(&gid));

        // 有効化前(未関連付け・隔離中)は暗号化・配送・解散・名簿変更・制御送信・
        // シード配布をすべて拒否する。
        let alice_payload = alice.group_encrypt(&gid, b"before activate").unwrap();
        let alice_dissolve = alice.prepare_group_dissolve(&gid).unwrap();
        assert!(matches!(
            bob.group_encrypt(&gid, b"mine"),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            bob.send_group_payload(&alice_peer, alice_payload, 1650),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            bob.prepare_group_dissolve(&gid),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            bob.group_add_member(&gid, bob.member_entry()),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            bob.group_add_members(&gid, &[bob.member_entry()]),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            bob.group_remove_member(
                &gid,
                &alice.account().account_id(),
                &alice.account().device().device_id(),
            ),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            bob.send_signed_group_control(&alice_peer, &alice_dissolve, 1650),
            Err(ClientError::Verification)
        ));
        assert!(matches!(
            bob.send_group_distribution(&alice_peer, &gid, false, 1650),
            Err(ClientError::Verification)
        ));

        // 未検証のまま承認した後、招待者の検証(Claim)が済んだので有効化する。
        bob.accept_group_invite_quarantined(&gid).unwrap();
        assert!(bob.group_is_quarantined(&gid));
        assert!(matches!(
            bob.group_encrypt(&gid, b"still quarantined"),
            Err(ClientError::Verification)
        ));
        assert_eq!(
            bob.activate_accepted_verified_invite(&gid).unwrap(),
            PromoteGroupOutcome::Activated
        );
        assert!(!bob.group_is_quarantined(&gid));

        // 有効化後は暗号化・配送・制御送信・シード配布・受信が通常どおりできる。
        let bob_payload = bob.group_encrypt(&gid, b"activated").unwrap();
        assert!(bob.send_group_payload(&alice_peer, bob_payload, 1690).is_ok());
        assert!(bob
            .send_signed_group_control(&alice_peer, &alice_dissolve, 1691)
            .is_ok());
        let seed_blob = bob
            .send_group_distribution(&alice_peer, &gid, false, 1700)
            .unwrap();
        let events = alice.receive(&seed_blob, 1701).unwrap();
        let ctl = events
            .iter()
            .find_map(|e| e.message.content.group_control.clone())
            .unwrap();
        let ev = alice.handle_group_control(
            &ctl,
            &bob.account().account_id(),
            &bob.account().device().verifying_key(),
        );
        assert!(matches!(ev, GroupEvent::SeedInstalled { group_id, .. } if group_id == gid), "{ev:?}");

        let payload = alice.group_encrypt(&gid, b"hello").unwrap();
        let msg_blob = alice
            .send_group_payload(&bob_peer, payload, 1800)
            .unwrap();
        let events = bob.receive(&msg_blob, 1801).unwrap();
        let pay = events
            .iter()
            .find_map(|e| e.message.content.group_payload.clone())
            .unwrap();
        let ev = bob.handle_group_payload(&pay);
        assert!(
            matches!(&ev, GroupEvent::Message { body, .. } if body.as_slice() == b"hello"),
            "{ev:?}"
        );

        // 非作成者は名簿載せ配布(roster_only=true)を生成できない。
        assert!(bob
            .send_group_distribution(&alice_peer, &gid, true, 1900)
            .is_err());

        // 作成者の名簿更新は引き続き機能する。
        let extra = kamelio_core::keys::DeviceKeys::generate(1000).public_keys();
        alice
            .group_add_member(
                &gid,
                MemberEntry {
                    account: [7u8; 32],
                    device: extra.device_id(),
                    device_vk: extra.verify.to_bytes(),
                },
            )
            .unwrap();
        let roster_blob = alice
            .send_group_distribution(&bob_peer, &gid, true, 2000)
            .unwrap();
        let events = bob.receive(&roster_blob, 2001).unwrap();
        let ctl = events
            .iter()
            .find_map(|e| e.message.content.group_control.clone())
            .unwrap();
        let ev = bob.handle_group_control_for_session(&peer_key, &ctl);
        assert!(
            matches!(ev, GroupEvent::RosterUpdated { group_id, .. } if group_id == gid),
            "{ev:?}"
        );
    }

    /// 隔離中に作成者が自分を名簿から外していた場合、検証時の再生で
    /// 状態を破棄し、結果を Activated ではなく Removed として返す。
    #[test]
    fn quarantined_invite_removed_by_creator_reports_removed_outcome() {
        let alice_acc = Account::create(1000).unwrap().account;
        let bob_acc = Account::create(1000).unwrap().account;
        let mut alice = Client::new(alice_acc, 5, 5);
        let mut bob = Client::new(bob_acc, 5, 5);
        let bob_peer = peer_of(&mut bob);

        // 未関連付けセッションで招待が届く(隔離)。
        let hi = alice.send_text(&bob_peer, "hi", 1500).unwrap();
        let events = bob.receive(&hi, 1501).unwrap();
        let peer_key = events[0].peer_key;
        let gid = alice.create_group();
        alice.group_add_member(&gid, bob.member_entry()).unwrap();
        let blob = alice
            .send_group_distribution(&bob_peer, &gid, false, 1600)
            .unwrap();
        let events = bob.receive(&blob, 1601).unwrap();
        let ctl = events
            .iter()
            .find_map(|e| e.message.content.group_control.clone())
            .unwrap();
        let ev = bob.handle_group_control_for_session(&peer_key, &ctl);
        assert!(matches!(ev, GroupEvent::Invited { .. }), "{ev:?}");
        bob.accept_group_invite_quarantined(&gid).unwrap();

        // 検証前に作成者が Bob を外す。名簿更新は隔離中のため保留される。
        alice
            .group_remove_member(
                &gid,
                &bob.account().account_id(),
                &bob.account().device().device_id(),
            )
            .unwrap();
        let removal = alice
            .send_group_distribution(&bob_peer, &gid, true, 1700)
            .unwrap();
        let events = bob.receive(&removal, 1701).unwrap();
        let ctl = events
            .iter()
            .find_map(|e| e.message.content.group_control.clone())
            .unwrap();
        let ev = bob.handle_group_control_for_session(&peer_key, &ctl);
        assert!(matches!(ev, GroupEvent::Error { .. }), "{ev:?}");
        // 名簿更新は隔離中のため適用されない(招待時のエポック = 作成者 + 追加メンバーの 2)。
        assert_eq!(bob.group_epoch(&gid), Some(2));

        // 検証で保留配布を再生すると自分が外れていたため破棄される。
        assert_eq!(
            bob.activate_accepted_verified_invite(&gid).unwrap(),
            PromoteGroupOutcome::Removed
        );
        assert!(!bob.group_ids().contains(&gid));
        assert!(!bob.group_is_quarantined(&gid));
        assert!(bob.group_members(&gid).is_empty());
    }
}
