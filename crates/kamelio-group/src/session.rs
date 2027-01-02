//! グループセッション: 名簿管理・メッセージ暗号化・鍵配布。
//!
//! ## 名簿の権威(v1)
//!
//! 作成者(creator)のみがメンバーの追加・削除を発行できる。
//! メンバーは作成者の端末署名つき配布メッセージでのみ名簿を更新する。
//! これは v1 の単純化で、複数管理者や合意型名簿は将来の拡張。
//!
//! ## 鍵配布の構造
//!
//! 各送信者は自分の送信鍵チェーンのシードを、他メンバー全員との
//! 1対1 E2EE チャネルで配る。メンバー変更時はエポックを進め、
//! 全員が新しいチェーンを生成して残メンバーに再配布する
//! (追放されたメンバーは新シードを知らず、以降のメッセージを読めない)。

use crate::chain::{ReceiverChain, SenderChain};
use crate::error::{GroupError, GroupResult};
use kamelio_cbor::Value;
use kamelio_core::hybrid::{HybridSignature, HybridSigningKey, HybridVerifyingKey};
use kamelio_core::keys::{AccountId, DeviceId};
use zeroize::Zeroizing;

/// v1 のグループ人数上限(配布コストは O(n^2) で増える)。
pub const MAX_GROUP_MEMBERS: usize = 32;

/// 隔離中(招待者の検証待ち)に作成者から届いた配布を保持する上限。
/// 検証後に到着順で再生するが、未検証の相手に状態を肥大させられないよう有界にする。
pub const MAX_PENDING_CREATOR_DISTRIBUTIONS: usize = 8;

/// メンバー識別情報。署名検証に必要な公開情報のみ。
#[derive(Clone, Debug, PartialEq)]
pub struct MemberEntry {
    pub account: AccountId,
    pub device: DeviceId,
    /// 端末のハイブリッド検証鍵(メッセージ署名の検証用)。
    pub device_vk: Vec<u8>,
}

/// グループメッセージの署名ラベル。
pub const LABEL_GROUP_MSG: &str = "kamelio-group-msg-v1";
/// 配布メッセージの署名ラベル。
pub const LABEL_DISTRIBUTION: &str = "kamelio-group-dist-v1";

fn account_bytes(v: &Value, key: &str) -> GroupResult<AccountId> {
    let b = v
        .get_bytes(key)
        .ok_or(GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
            "account field",
        )))?;
    if b.len() != 32 {
        return Err(GroupError::Core(
            kamelio_core::error::CoreError::MalformedObject("account len"),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    Ok(out)
}

fn device_bytes(v: &Value, key: &str) -> GroupResult<DeviceId> {
    let b = v
        .get_bytes(key)
        .ok_or(GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
            "device field",
        )))?;
    if b.len() != 16 {
        return Err(GroupError::Core(
            kamelio_core::error::CoreError::MalformedObject("device len"),
        ));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(b);
    Ok(out)
}

fn member_list_encode(members: &[MemberEntry]) -> Value {
    Value::Array(
        members
            .iter()
            .map(|m| {
                Value::map(vec![
                    ("account", Value::bytes(m.account.to_vec())),
                    ("device", Value::bytes(m.device.to_vec())),
                    ("vk", Value::bytes(m.device_vk.clone())),
                ])
            })
            .collect(),
    )
}

fn validate_roster(members: &[MemberEntry]) -> GroupResult<()> {
    let err = || {
        GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
            "member list",
        ))
    };
    if members.len() > MAX_GROUP_MEMBERS {
        return Err(err());
    }
    let mut seen = std::collections::HashSet::with_capacity(members.len());
    for m in members {
        if m.device_vk.len() != kamelio_core::hybrid::HYBRID_VK_LEN {
            return Err(err());
        }
        let vk = HybridVerifyingKey::from_bytes(&m.device_vk).map_err(|_| err())?;
        // device_id は検証鍵由来の自己証明。一致しない鍵を別人の device_id に
        // 載せると、署名の帰属と名簿の端末束縛がずれる。
        if kamelio_core::keys::device_id_of(&vk) != m.device {
            return Err(err());
        }
        if !seen.insert((m.account, m.device)) {
            return Err(err());
        }
    }
    Ok(())
}

fn member_list_decode(v: &Value) -> GroupResult<Vec<MemberEntry>> {
    let err = || {
        GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
            "member list",
        ))
    };
    let arr = match v {
        Value::Array(a) => a,
        _ => return Err(err()),
    };
    // 名簿は相手(作成者)由来の未信頼入力。人数・重複・鍵妥当性を検査し、
    // 招待による状態の肥大や重複エントリによる鍵束縛迂回を防ぐ。
    if arr.len() > MAX_GROUP_MEMBERS {
        return Err(err());
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if item.as_map().map(|m| m.len()) != Some(3) {
            return Err(err());
        }
        let vk = item.get_bytes("vk").ok_or_else(err)?;
        if vk.len() != kamelio_core::hybrid::HYBRID_VK_LEN {
            return Err(err());
        }
        out.push(MemberEntry {
            account: account_bytes(item, "account")?,
            device: device_bytes(item, "device")?,
            device_vk: vk.to_vec(),
        });
    }
    validate_roster(&out)?;
    Ok(out)
}

fn encode_pending_distribution(dist: &DistributionMessage) -> Value {
    Value::map(vec![
        ("group", Value::bytes(dist.group_id.to_vec())),
        ("epoch", Value::Uint(dist.epoch)),
        ("sender", Value::bytes(dist.sender.to_vec())),
        ("sender_device", Value::bytes(dist.sender_device.to_vec())),
        ("seed", Value::bytes(dist.seed.to_vec())),
        ("roster_only", Value::Uint(dist.roster_only as u64)),
        ("roster", member_list_encode(&dist.roster)),
    ])
}

fn decode_pending_distribution(item: &Value) -> GroupResult<DistributionMessage> {
    let err = || {
        GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
            "pending creator distribution",
        ))
    };
    let group_bytes = item.get_bytes("group").ok_or_else(err)?;
    if group_bytes.len() != 32 {
        return Err(err());
    }
    let mut group_id = [0u8; 32];
    group_id.copy_from_slice(group_bytes);
    let seed_bytes = item.get_bytes("seed").ok_or_else(err)?;
    if seed_bytes.len() != 32 {
        return Err(err());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(seed_bytes);
    let roster_only = match item.get_uint("roster_only") {
        Some(0) => false,
        Some(1) => true,
        _ => return Err(err()),
    };
    let roster = member_list_decode(item.get("roster").ok_or_else(err)?)?;
    Ok(DistributionMessage {
        group_id,
        epoch: item.get_uint("epoch").ok_or_else(err)?,
        sender: account_bytes(item, "sender")?,
        sender_device: device_bytes(item, "sender_device")?,
        seed,
        roster_only,
        roster,
    })
}

// ---------------------------------------------------------------------------
// 配布メッセージ
// ---------------------------------------------------------------------------

/// 鍵配布メッセージ。1対1 E2EE チャネル内を流れ、署名つき。
///
/// 2 種の用途を 1 形式で扱う:
/// - `roster_only: false` — 送信者のチェーンシードの配布(通常)
/// - `roster_only: true` — 名簿更新のみ(メンバー追加/削除の通知)
#[derive(Clone)]
pub struct DistributionMessage {
    pub group_id: [u8; 32],
    pub epoch: u64,
    /// この配布の送信者(チェーンの持ち主)。
    pub sender: AccountId,
    pub sender_device: DeviceId,
    /// 送信鍵チェーンのシード。roster_only のときゼロ。
    /// 秘密値なので Zeroizing で保持する。
    pub seed: Zeroizing<[u8; 32]>,
    pub roster_only: bool,
    /// 現在の名簿(作成者が権威)。
    pub roster: Vec<MemberEntry>,
}

impl DistributionMessage {
    fn encode_body(&self) -> GroupResult<Zeroizing<Vec<u8>>> {
        // 本体はシードを含むため、値ツリー・出力ともにゼロ化する。
        Ok(kamelio_cbor::encode_secret(&Zeroizing::new(Value::map(vec![
            ("v", Value::Uint(1)),
            ("group", Value::bytes(self.group_id.to_vec())),
            ("epoch", Value::Uint(self.epoch)),
            ("sender", Value::bytes(self.sender.to_vec())),
            ("sender_device", Value::bytes(self.sender_device.to_vec())),
            ("seed", Value::bytes(self.seed.to_vec())),
            ("roster_only", Value::Uint(self.roster_only as u64)),
            ("roster", member_list_encode(&self.roster)),
        ])))?)
    }

    /// 署名つきでエンコードする。シードを含むので結果はゼロ化つきで返す。
    pub fn encode_signed(&self, key: &HybridSigningKey) -> GroupResult<Zeroizing<Vec<u8>>> {
        let body = self.encode_body()?;
        let sig = key.sign(LABEL_DISTRIBUTION, &body)?;
        Ok(kamelio_cbor::encode_secret(&Zeroizing::new(Value::map(vec![
            ("body", Value::bytes(body.to_vec())),
            ("sig", Value::bytes(sig.to_bytes())),
        ])))?)
    }

    /// 署名を検証せずに送信者情報だけを覗き見る。
    ///
    /// 検証鍵の選択(名簿のどのエントリで検証すべきか)のために使う。
    /// 返り値は (sender, sender_device, group_id)。この情報自体は
    /// 未検証なので、鍵の選択以外に使ってはならない。
    pub fn peek_sender(bytes: &[u8]) -> GroupResult<(AccountId, DeviceId, [u8; 32])> {
        let err = || {
            GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
                "distribution",
            ))
        };
        // ネットワークから届く配布メッセージは未信頼入力なので厳格なノード予算で読む。
        let outer = kamelio_cbor::decode_secret_strict_with_limits(
            bytes,
            kamelio_cbor::DEFAULT_MAX_SIZE,
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        let body = outer.get_bytes("body").ok_or_else(err)?;
        let v = kamelio_cbor::decode_secret_strict_with_limits(
            body,
            body.len().max(1024),
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        let mut group_id = [0u8; 32];
        let g = v.get_bytes("group").ok_or_else(err)?;
        if g.len() != 32 {
            return Err(err());
        }
        group_id.copy_from_slice(g);
        Ok((
            account_bytes(&v, "sender")?,
            device_bytes(&v, "sender_device")?,
            group_id,
        ))
    }

    /// デコードして署名検証する。`sender_vk` は自称 sender の検証鍵。
    pub fn decode_signed(bytes: &[u8], sender_vk: &HybridVerifyingKey) -> GroupResult<Self> {
        let err = || {
            GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
                "distribution",
            ))
        };
        // ネットワークから届く配布メッセージは未信頼入力なので厳格なノード予算で読む。
        let outer = kamelio_cbor::decode_secret_strict_with_limits(
            bytes,
            kamelio_cbor::DEFAULT_MAX_SIZE,
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        let body = outer.get_bytes("body").ok_or_else(err)?;
        let sig_bytes = outer.get_bytes("sig").ok_or_else(err)?;
        let sig = HybridSignature::from_bytes(sig_bytes).map_err(GroupError::Core)?;
        sender_vk
            .verify(LABEL_DISTRIBUTION, body, &sig)
            .map_err(|_| GroupError::InvalidSignature)?;
        let v = kamelio_cbor::decode_secret_strict_with_limits(
            body,
            body.len().max(1024),
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        if v.get_uint("v") != Some(1) {
            return Err(err());
        }
        let seed_b = v.get_bytes("seed").ok_or_else(err)?;
        if seed_b.len() != 32 {
            return Err(err());
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(seed_b);
        let mut group_id = [0u8; 32];
        let g = v.get_bytes("group").ok_or_else(err)?;
        if g.len() != 32 {
            return Err(err());
        }
        group_id.copy_from_slice(g);
        let roster_only = match v.get_uint("roster_only") {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(err()),
        };
        let roster = member_list_decode(v.get("roster").ok_or_else(err)?)?;
        let sender_device = device_bytes(&v, "sender_device")?;
        // sender_vk は sender_device の検証鍵でなければならない。
        if kamelio_core::keys::device_id_of(sender_vk) != sender_device {
            return Err(GroupError::InvalidSignature);
        }
        Ok(DistributionMessage {
            group_id,
            epoch: v.get_uint("epoch").ok_or_else(err)?,
            sender: account_bytes(&v, "sender")?,
            sender_device,
            seed,
            roster_only,
            roster,
        })
    }
}

// ---------------------------------------------------------------------------
// グループメッセージ(暗号文)
// ---------------------------------------------------------------------------

/// 送信済みグループメッセージのワイヤ形式。
pub struct GroupMessage {
    pub group_id: [u8; 32],
    pub epoch: u64,
    pub sender: AccountId,
    pub sender_device: DeviceId,
    pub iteration: u64,
    pub ciphertext: Vec<u8>,
    pub signature: Vec<u8>,
}

impl GroupMessage {
    /// 署名入力: ヘッダーと暗号文の確定的エンコード。
    fn signing_bytes(&self) -> GroupResult<Vec<u8>> {
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("group", Value::bytes(self.group_id.to_vec())),
            ("epoch", Value::Uint(self.epoch)),
            ("sender", Value::bytes(self.sender.to_vec())),
            ("sender_device", Value::bytes(self.sender_device.to_vec())),
            ("iteration", Value::Uint(self.iteration)),
            ("ct", Value::bytes(self.ciphertext.clone())),
        ]))?)
    }

    pub fn encode(&self) -> GroupResult<Vec<u8>> {
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("group", Value::bytes(self.group_id.to_vec())),
            ("epoch", Value::Uint(self.epoch)),
            ("sender", Value::bytes(self.sender.to_vec())),
            ("sender_device", Value::bytes(self.sender_device.to_vec())),
            ("iteration", Value::Uint(self.iteration)),
            ("ct", Value::bytes(self.ciphertext.clone())),
            ("sig", Value::bytes(self.signature.clone())),
        ]))?)
    }

    pub fn decode(bytes: &[u8]) -> GroupResult<Self> {
        let err = || {
            GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
                "group message",
            ))
        };
        let v = kamelio_cbor::decode(bytes)?;
        if v.get_uint("v") != Some(1) {
            return Err(err());
        }
        let mut group_id = [0u8; 32];
        let g = v.get_bytes("group").ok_or_else(err)?;
        if g.len() != 32 {
            return Err(err());
        }
        group_id.copy_from_slice(g);
        Ok(GroupMessage {
            group_id,
            epoch: v.get_uint("epoch").ok_or_else(err)?,
            sender: account_bytes(&v, "sender")?,
            sender_device: device_bytes(&v, "sender_device")?,
            iteration: v.get_uint("iteration").ok_or_else(err)?,
            ciphertext: v.get_bytes("ct").ok_or_else(err)?.to_vec(),
            signature: v.get_bytes("sig").ok_or_else(err)?.to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// グループセッション
// ---------------------------------------------------------------------------

/// 自分が追放されたことを示す。
#[derive(Debug)]
pub struct RemovedSelf;

/// 配布メッセージを適用した結果。
#[derive(Debug)]
pub struct AppliedDistribution {
    /// 自分が名簿から外れた場合 Some。
    pub removed_self: Option<RemovedSelf>,
    /// 名簿またはエポックが更新された(作成者からのエポック更新)。
    /// チェーンシードの配布だけを受理した場合は false。
    pub roster_updated: bool,
}

/// 1 つのグループに関するメンバー視点の状態。
pub struct GroupSession {
    pub group_id: [u8; 32],
    pub epoch: u64,
    pub creator: AccountId,
    /// 自分のアカウント・端末。
    own_account: AccountId,
    own_device: DeviceId,
    members: Vec<MemberEntry>,
    /// 自分の送信チェーン。
    own_chain: SenderChain,
    /// 他メンバーの受信チェーン。
    peer_chains: std::collections::HashMap<(AccountId, DeviceId), ReceiverChain>,
    /// 招待者(名簿の作成者)がアカウントと端末鍵の対応を検証済みか。
    /// 未関連付けセッション由来の招待は検証が済むまで false とし、
    /// 作成者権限・名簿更新・メッセージの送受信を一切信用しない。
    creator_verified: bool,
    /// 未検証の招待を利用者が承認済みか(検証後に通常のグループへ有効化する)。
    quarantine_accepted: bool,
    /// 隔離中に届いた作成者からの配布(名簿更新・シード配布)の保留。
    /// 検証前は状態に適用せず、検証が完了した時点で到着順に再生する。
    pending_creator_distributions: Vec<DistributionMessage>,
}

impl GroupSession {
    /// グループを作成する(作成者視点)。自分だけがメンバーの状態。
    pub fn create(own_account: AccountId, own_device: DeviceId, own_vk: &[u8]) -> Self {
        let group_id: [u8; 32] = kamelio_crypto::rng::random_bytes();
        GroupSession {
            group_id,
            epoch: 1,
            creator: own_account,
            own_account,
            own_device,
            members: vec![MemberEntry {
                account: own_account,
                device: own_device,
                device_vk: own_vk.to_vec(),
            }],
            own_chain: SenderChain::generate(),
            peer_chains: std::collections::HashMap::new(),
            creator_verified: true,
            quarantine_accepted: false,
            pending_creator_distributions: Vec::new(),
        }
    }

    /// 配布メッセージを受けてグループに参加する(非作成者視点)。
    ///
    /// 作成者からの初期配布で名簿を学び、自分のチェーンを生成する。
    /// 自分のシード配布は別途 `distribution_for_self` で行う。
    pub fn join(
        dist: &DistributionMessage,
        own_account: AccountId,
        own_device: DeviceId,
    ) -> GroupResult<Self> {
        // 初期参加の配布はチェーンシードを運ぶ必要がある。roster_only 配布で
        // 参加を許すと、名簿を手に入れた非作成者が自分の署名で偽の招待を作り、
        // 受信者を「自分を名乗るグループ」へ参加させられる(権威の混同)。
        if dist.roster_only {
            return Err(GroupError::Unauthorized);
        }
        validate_roster(&dist.roster)?;
        if !dist.roster.iter().any(|m| m.account == own_account && m.device == own_device) {
            return Err(GroupError::Unauthorized);
        }
        // 作成者(=配布の送信者)自身が名簿にいない配布は不正。
        // 作成者は常にメンバーなので、これを欠く配布は偽造か破損。
        if !dist
            .roster
            .iter()
            .any(|m| m.account == dist.sender && m.device == dist.sender_device)
        {
            return Err(GroupError::Unauthorized);
        }
        let mut peer_chains = std::collections::HashMap::new();
        if !dist.roster_only {
            peer_chains.insert(
                (dist.sender, dist.sender_device),
                ReceiverChain::from_seed(&dist.seed),
            );
        }
        Ok(GroupSession {
            group_id: dist.group_id,
            epoch: dist.epoch,
            creator: dist.sender, // 初期配布の送信者は作成者
            own_account,
            own_device,
            members: dist.roster.clone(),
            own_chain: SenderChain::generate(),
            peer_chains,
            creator_verified: true,
            quarantine_accepted: false,
            pending_creator_distributions: Vec::new(),
        })
    }

    /// 招待者(作成者)のアカウントと端末鍵の対応が検証済みか。
    pub fn is_creator_verified(&self) -> bool {
        self.creator_verified
    }

    /// 未検証の招待を隔離中か。隔離中は作成者権限・名簿更新・送受信を行わない。
    pub fn is_quarantined(&self) -> bool {
        !self.creator_verified
    }

    /// 未関連付けセッション由来の招待として、検証が済むまで隔離する。
    pub fn mark_creator_unverified(&mut self) {
        self.creator_verified = false;
        self.quarantine_accepted = false;
    }

    /// 招待者の検証が完了したので通常のグループとして有効化する。
    /// 隔離中に届いていた作成者の配布(名簿更新・シード配布)を到着順に再生する。
    /// 返り値は再生の結果、自分が名簿から外れていたか(呼び出し側で破棄する)。
    pub fn mark_creator_verified(&mut self) -> bool {
        self.creator_verified = true;
        self.quarantine_accepted = false;
        let buffered = std::mem::take(&mut self.pending_creator_distributions);
        for dist in buffered {
            // 検証済みの作成者からの正規の配布。1 件失敗しても後続の
            // より新しいエポックの配布は適用できるため続ける。
            let _ = self.apply_distribution_detailed(&dist);
        }
        !self
            .members
            .iter()
            .any(|m| m.account == self.own_account && m.device == self.own_device)
    }

    /// 検証待ちで保留中の作成者配布の件数(テスト・観測用)。
    pub fn pending_creator_distribution_count(&self) -> usize {
        self.pending_creator_distributions.len()
    }

    /// 隔離中の招待を利用者が承認済みか。
    pub fn is_quarantine_accepted(&self) -> bool {
        self.quarantine_accepted
    }

    /// 隔離中の招待の承認状態を記録する。
    pub fn set_quarantine_accepted(&mut self, accepted: bool) {
        self.quarantine_accepted = accepted;
    }

    /// 自分がこのグループの作成者か(作成者権限の確認用)。
    pub fn is_own_creator(&self) -> bool {
        self.own_account == self.creator
    }

    /// メンバー一覧。
    pub fn members(&self) -> &[MemberEntry] {
        &self.members
    }

    /// 指定メンバーの検証鍵(名簿内の登録値)。
    pub fn member_vk(&self, account: &AccountId, device: &DeviceId) -> Option<Vec<u8>> {
        self.members
            .iter()
            .find(|m| m.account == *account && m.device == *device)
            .map(|m| m.device_vk.clone())
    }

    /// 自分の送信チェーンの配布メッセージを組み立てる。
    ///
    /// 新メンバー加入時や自分の参加直後に、他メンバーへ送る。
    pub fn distribution_for_self(&self) -> DistributionMessage {
        // 名簿を載せるのは作成者の配布だけ。非作成者の配布に名簿を
        // 載せると、招待より先にメンバー配布が届いた受信者がメンバーを
        // 作成者と誤認して join しうる(権威の混同)。非作成者の名簿は
        // apply_distribution でも無視されるため、空でよい。
        let roster = if self.own_account == self.creator && self.creator_verified {
            self.members.clone()
        } else {
            Vec::new()
        };
        DistributionMessage {
            group_id: self.group_id,
            epoch: self.epoch,
            sender: self.own_account,
            sender_device: self.own_device,
            seed: Zeroizing::new(*self.own_chain.seed()),
            roster_only: false,
            roster,
        }
    }

    /// 配布メッセージを処理する。
    ///
    /// - チェーンシードつき: 送信者の受信チェーンを(再)インストール
    /// - roster_only で作成者から: 名簿とエポックを更新
    ///   (自分が外されていれば RemovedSelf を返す)
    ///
    /// エポックが進んだ配布では、古い受信チェーンは破棄される
    /// (追放メンバーの鍵で書かれた遅延メッセージを無効化)。
    pub fn apply_distribution(
        &mut self,
        dist: &DistributionMessage,
    ) -> GroupResult<Option<RemovedSelf>> {
        self.apply_distribution_detailed(dist).map(|r| r.removed_self)
    }

    /// `apply_distribution` と同じだが、名簿・エポックが更新されたかどうかも返す。
    /// チェーンシードの配布だけを受けた呼び出し側が、名簿更新と取り違えて
    /// 自分のシード配布を再開始しないようにするため。
    pub fn apply_distribution_detailed(
        &mut self,
        dist: &DistributionMessage,
    ) -> GroupResult<AppliedDistribution> {
        if dist.group_id != self.group_id {
            return Err(GroupError::UnknownGroupOrSender);
        }
        // 招待者の検証が済むまでは、名簿に載っている端末の署名を信用しない
        // (成り済ましの名簿では「作成者」のアカウントに攻撃者の端末が載る)。
        // エポック更新・名簿の書き換え・シード配布をすべて拒否する。
        if !self.creator_verified {
            // 検証前は状態に適用しない(成り済ましの名簿・エポック・シードを
            // 一切信用しない)。招待時の名簿に載っている作成者端末からの配布だけは、
            // 検証後に再生できるよう有界の保留に積む(ここではまだ適用しない)。
            if dist.sender == self.creator
                && self
                    .members
                    .iter()
                    .any(|m| m.account == dist.sender && m.device == dist.sender_device)
                && dist.epoch >= self.epoch
            {
                if self.pending_creator_distributions.len()
                    >= MAX_PENDING_CREATOR_DISTRIBUTIONS
                {
                    self.pending_creator_distributions.remove(0);
                }
                self.pending_creator_distributions.push(dist.clone());
            }
            return Err(GroupError::Unauthorized);
        }
        // 現行名簿に在籍する端末からの配布のみ受理(追放済みの作成者別端末等を拒否)。
        if !self
            .members
            .iter()
            .any(|m| m.account == dist.sender && m.device == dist.sender_device)
        {
            return Err(GroupError::UnknownGroupOrSender);
        }
        if dist.epoch < self.epoch {
            return Err(GroupError::EpochMismatch {
                current: self.epoch,
                received: dist.epoch,
            });
        }
        let creator_update = dist.sender == self.creator;
        if !creator_update && dist.epoch != self.epoch {
            return Err(GroupError::EpochMismatch {
                current: self.epoch,
                received: dist.epoch,
            });
        }

        // すべての検証を self 変更前に完了し、失敗時に半端な状態破壊を起こさない。
        let advancing_epoch = creator_update && dist.epoch > self.epoch;
        if advancing_epoch {
            validate_roster(&dist.roster)?;
            // 作成者自身が名簿から欠落している配布は不正(join と同一基準)。
            if !dist
                .roster
                .iter()
                .any(|m| m.account == dist.sender && m.device == dist.sender_device)
            {
                return Err(GroupError::Unauthorized);
            }
        } else if creator_update && dist.roster != self.members {
            // 同一エポック内での名簿差し替えは禁止(メンバー一時除外→再追加による
            // 受信チェーンコミットメント消去・リプレイを防ぐ)。
            return Err(GroupError::EpochMismatch {
                current: self.epoch,
                received: dist.epoch,
            });
        }

        let effective_members = if advancing_epoch {
            &dist.roster
        } else {
            &self.members
        };
        let key = (dist.sender, dist.sender_device);
        let mut install_seed = false;
        if !dist.roster_only {
            // 送信者が名簿にいる場合のみチェーンを受理。
            let known = effective_members
                .iter()
                .any(|m| m.account == dist.sender && m.device == dist.sender_device);
            if !known {
                return Err(GroupError::UnknownGroupOrSender);
            }
            if advancing_epoch {
                install_seed = true;
            } else if let Some(existing) = self.peer_chains.get(&key) {
                // 同一エポック内で既に受信チェーンがある場合:
                // 同一シードの重複配送は no-op、別シードへの上書きはチェーン巻き戻し
                // (S1 -> S2 -> S1 のリプレイ)につながるため拒否する。
                if !existing.matches_seed(&dist.seed) {
                    return Err(GroupError::IterationRollback);
                }
            } else {
                install_seed = true;
            }
        }

        // ここから状態更新(すべての検証に通過済み)。
        if advancing_epoch {
            // エポックが進んだ: 受信チェーンは全破棄。各送信者の
            // 新しいチェーンシードが別途届くまで復号できない。
            self.peer_chains.clear();
            self.epoch = dist.epoch;
            // 自分も新しいチェーンに切り替える。
            self.own_chain = SenderChain::generate();
            self.members = dist.roster.clone();
        }
        if install_seed {
            self.peer_chains.insert(key, ReceiverChain::from_seed(&dist.seed));
        }
        // 自分が名簿から外れていないか確認。
        let still_member = self
            .members
            .iter()
            .any(|m| m.account == self.own_account && m.device == self.own_device);
        Ok(AppliedDistribution {
            removed_self: if still_member {
                None
            } else {
                Some(RemovedSelf)
            },
            roster_updated: advancing_epoch,
        })
    }

    /// メンバー追加(作成者のみ)。エポックを進めて名簿を更新する。
    ///
    /// 呼び出し後、作成者は新名簿の roster_only 配布を全員に、
    /// 自分の新チェーンシードの配布を全員に送る必要がある。
    /// 新メンバーには初期参加用の配布(シードつき現名簿)を送る。
    pub fn add_member(&mut self, entry: MemberEntry) -> GroupResult<()> {
        if self.own_account != self.creator || !self.creator_verified {
            return Err(GroupError::Unauthorized);
        }
        if self.members.len() >= MAX_GROUP_MEMBERS {
            return Err(GroupError::CapacityExceeded);
        }
        // 鍵は検証可能な形式で、device_id が鍵由来と一致すること(名簿のデコードと同じ基準)。
        let vk = HybridVerifyingKey::from_bytes(&entry.device_vk).map_err(GroupError::Core)?;
        if kamelio_core::keys::device_id_of(&vk) != entry.device {
            return Err(GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
                "member device mismatch",
            )));
        }
        if self.members.iter().any(|m| m.account == entry.account && m.device == entry.device) {
            return Ok(()); // 既にメンバー
        }
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(GroupError::CapacityExceeded)?;
        self.members.push(entry);
        self.bump_epoch(next_epoch);
        Ok(())
    }

    /// メンバー追加の原子バッチ(作成者のみ)。
    ///
    /// 追加予定エントリを状態変更の前にすべて検査し、容量・鍵形式・エポックの
    /// いずれかに問題があれば 1 件も適用しない。状態巻き戻しはメッセージ鍵の
    /// 再使用に繋がるためロールバックはせず、失敗しうる条件を変更前に排除する。
    /// 途中で配布を挟まない限り、追加ごとの中間エポックを観測する者はいないので
    /// エポックは追加件数分まとめて進める。
    pub fn add_members(&mut self, entries: &[MemberEntry]) -> GroupResult<usize> {
        if self.own_account != self.creator || !self.creator_verified {
            return Err(GroupError::Unauthorized);
        }
        let mut additions: Vec<MemberEntry> = Vec::new();
        for entry in entries {
            let vk = HybridVerifyingKey::from_bytes(&entry.device_vk).map_err(GroupError::Core)?;
            if kamelio_core::keys::device_id_of(&vk) != entry.device {
                return Err(GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
                    "member device mismatch",
                )));
            }
            let duplicate = self
                .members
                .iter()
                .chain(additions.iter())
                .any(|m| m.account == entry.account && m.device == entry.device);
            if !duplicate {
                additions.push(entry.clone());
            }
        }
        if self.members.len() + additions.len() > MAX_GROUP_MEMBERS {
            return Err(GroupError::CapacityExceeded);
        }
        let next_epoch = self
            .epoch
            .checked_add(additions.len() as u64)
            .ok_or(GroupError::CapacityExceeded)?;
        if additions.is_empty() {
            return Ok(0);
        }
        let count = additions.len();
        self.members.extend(additions);
        self.bump_epoch(next_epoch);
        Ok(count)
    }

    /// メンバー削除(作成者のみ)。エポックを進め、以降の鍵から外す。
    pub fn remove_member(&mut self, account: &AccountId, device: &DeviceId) -> GroupResult<()> {
        if self.own_account != self.creator || !self.creator_verified {
            return Err(GroupError::Unauthorized);
        }
        if *account == self.own_account && *device == self.own_device {
            return Err(GroupError::SelfTargeted);
        }
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(GroupError::CapacityExceeded)?;
        self.members
            .retain(|m| !(m.account == *account && m.device == *device));
        self.bump_epoch(next_epoch);
        Ok(())
    }

    fn bump_epoch(&mut self, next_epoch: u64) {
        self.epoch = next_epoch;
        self.peer_chains.clear();
        self.own_chain = SenderChain::generate();
    }

    /// 名簿更新通知用の配布メッセージ(作成者がメンバーに送る)。
    ///
    /// 名簿そのものは作成者だけの権威なので、非作成者(または未検証の
    /// 隔離中セッション)は名簿を載せない。非作成者がフル名簿を載せた
    /// 署名済み配布を作ると、招待より先に届いた受信者を偽の作成者へ
    /// 参加させられる(招待の毒化)。
    pub fn roster_update_distribution(&self) -> DistributionMessage {
        let roster = if self.own_account == self.creator && self.creator_verified {
            self.members.clone()
        } else {
            Vec::new()
        };
        DistributionMessage {
            group_id: self.group_id,
            epoch: self.epoch,
            sender: self.own_account,
            sender_device: self.own_device,
            seed: Zeroizing::new([0u8; 32]),
            roster_only: true,
            roster,
        }
    }

    /// 解散用の名簿更新配布(作成者のみ)。エポックを 1 だけ進め、名簿を作成者
    /// 自身のエントリだけにする。これを受けた他のメンバーは全員自分が名簿から
    /// 外れたものとしてグループを破棄する。メンバー数回の remove_member を
    /// 中間エポックなしに一括で反映するのと同じ効果で、同じバイト列を何度でも
    /// 再送できる(冪等)ため、部分配送失敗からの回復に使える。
    pub fn dissolve_distribution(&self) -> GroupResult<DistributionMessage> {
        if self.own_account != self.creator || !self.creator_verified {
            return Err(GroupError::Unauthorized);
        }
        let own_entry = self
            .members
            .iter()
            .find(|m| m.account == self.own_account && m.device == self.own_device)
            .cloned()
            .ok_or(GroupError::Unauthorized)?;
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(GroupError::CapacityExceeded)?;
        Ok(DistributionMessage {
            group_id: self.group_id,
            epoch: next_epoch,
            sender: self.own_account,
            sender_device: self.own_device,
            seed: Zeroizing::new([0u8; 32]),
            roster_only: true,
            roster: vec![own_entry],
        })
    }

    /// グループにメッセージを送信する。
    ///
    /// 1 回の Camellia-256/GCM 暗号化で全メンバーに届く
    /// (ペアワイズではなく、同じ暗号文を各配送先に複製する)。
    pub fn encrypt(&mut self, plaintext: &[u8], key: &HybridSigningKey) -> GroupResult<Vec<u8>> {
        if !self.creator_verified {
            return Err(GroupError::Unauthorized);
        }
        let (iteration, msg_key, nonce) = self.own_chain.next_message_key()?;
        // AAD: ヘッダー情報を認証に束縛。
        let aad = self.aad_bytes(iteration)?;
        let ciphertext = kamelio_crypto::aead::encrypt(&msg_key, &nonce, &aad, plaintext)?;
        let mut msg = GroupMessage {
            group_id: self.group_id,
            epoch: self.epoch,
            sender: self.own_account,
            sender_device: self.own_device,
            iteration,
            ciphertext,
            signature: Vec::new(),
        };
        let sig = key.sign(LABEL_GROUP_MSG, &msg.signing_bytes()?)?;
        msg.signature = sig.to_bytes();
        msg.encode()
    }

    fn aad_bytes(&self, iteration: u64) -> GroupResult<Vec<u8>> {
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("group", Value::bytes(self.group_id.to_vec())),
            ("epoch", Value::Uint(self.epoch)),
            ("sender", Value::bytes(self.own_account.to_vec())),
            ("sender_device", Value::bytes(self.own_device.to_vec())),
            ("iteration", Value::Uint(iteration)),
        ]))?)
    }

    /// 受信メッセージを検証・復号する。
    ///
    /// 検証順序: エポック → 署名(名簿の検証鍵) → AEAD → 平文。
    /// 署名検証により、他のグループメンバーによるなりすましを防ぐ
    /// (送信鍵は対称なので、署名がなければメンバーは互いに偽装できる)。
    pub fn decrypt(&mut self, bytes: &[u8]) -> GroupResult<Zeroizing<Vec<u8>>> {
        if !self.creator_verified {
            return Err(GroupError::Unauthorized);
        }
        let msg = GroupMessage::decode(bytes)?;
        if msg.group_id != self.group_id {
            return Err(GroupError::UnknownGroupOrSender);
        }
        if msg.epoch != self.epoch {
            return Err(GroupError::EpochMismatch {
                current: self.epoch,
                received: msg.epoch,
            });
        }
        // 署名検証。
        let member = self
            .members
            .iter()
            .find(|m| m.account == msg.sender && m.device == msg.sender_device)
            .ok_or(GroupError::UnknownGroupOrSender)?;
        let vk = HybridVerifyingKey::from_bytes(&member.device_vk).map_err(GroupError::Core)?;
        let sig = HybridSignature::from_bytes(&msg.signature).map_err(GroupError::Core)?;
        vk.verify(LABEL_GROUP_MSG, &msg.signing_bytes()?, &sig)
            .map_err(|_| GroupError::InvalidSignature)?;
        // 復号(投機的実行: AEAD 成功後にのみチェーン状態を確定する)。
        let chain = self
            .peer_chains
            .get_mut(&(msg.sender, msg.sender_device))
            .ok_or(GroupError::UnknownGroupOrSender)?;
        let mut work = chain.clone_state();
        let (key, nonce) = work.message_key_for(msg.iteration)?;
        let aad = kamelio_cbor::encode(&Value::map(vec![
            ("group", Value::bytes(msg.group_id.to_vec())),
            ("epoch", Value::Uint(msg.epoch)),
            ("sender", Value::bytes(msg.sender.to_vec())),
            ("sender_device", Value::bytes(msg.sender_device.to_vec())),
            ("iteration", Value::Uint(msg.iteration)),
        ]))?;
        let pt = kamelio_crypto::aead::decrypt(&key, &nonce, &aad, &msg.ciphertext)?;
        *chain = work;
        Ok(Zeroizing::new(pt))
    }

    /// 状態を CBOR にエクスポートする(永続化用、秘密情報を含む)。
    ///
    /// 送信チェーン・受信チェーンのシードを含むため、平文で保存せず
    /// Vault 等で暗号化して保管すること。
    pub fn export(&self) -> GroupResult<Zeroizing<Vec<u8>>> {
        let members = member_list_encode(&self.members);
        let (own_iter, own_ck) = self.own_chain.export();
        let peers: Vec<Value> = self
            .peer_chains
            .iter()
            .map(|((acc, dev), chain)| {
                let (ck, iter, skipped, commitment) = chain.export();
                Value::map(vec![
                    ("account", Value::bytes(acc.to_vec())),
                    ("device", Value::bytes(dev.to_vec())),
                    ("chain_key", Value::bytes(ck.to_vec())),
                    // FS のため受信チェーンの初期シードは保存しない
                    // (重複配布検出用のコミットメントのみ)。
                    ("seed_commitment", Value::bytes(commitment.to_vec())),
                    ("iteration", Value::Uint(iter)),
                    (
                        "skipped",
                        Value::Array(
                            skipped
                                .iter()
                                .map(|(i, s)| {
                                    Value::map(vec![
                                        ("i", Value::Uint(*i)),
                                        ("s", Value::bytes(s.to_vec())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let v = Zeroizing::new(Value::map(vec![
            ("v", Value::Uint(1)),
            ("group", Value::bytes(self.group_id.to_vec())),
            ("epoch", Value::Uint(self.epoch)),
            ("creator", Value::bytes(self.creator.to_vec())),
            ("own_account", Value::bytes(self.own_account.to_vec())),
            ("own_device", Value::bytes(self.own_device.to_vec())),
            ("members", members),
            ("own_seed", Value::bytes(self.own_chain.seed().to_vec())),
            ("own_chain_key", Value::bytes(own_ck.to_vec())),
            ("own_iteration", Value::Uint(own_iter)),
            ("peers", Value::Array(peers)),
            ("creator_verified", Value::Uint(self.creator_verified as u64)),
            ("quarantine_accepted", Value::Uint(self.quarantine_accepted as u64)),
            (
                "pending_creator_distributions",
                Value::Array(
                    self.pending_creator_distributions
                        .iter()
                        .map(encode_pending_distribution)
                        .collect(),
                ),
            ),
        ]));
        Ok(kamelio_cbor::encode_secret(&v)?)
    }

    /// エクスポート状態から復元する。
    pub fn import(bytes: &[u8]) -> GroupResult<Self> {
        let err = || {
            GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
                "group session export",
            ))
        };
        let v = kamelio_cbor::decode_secret_with_limits(
            bytes,
            bytes.len().max(1024),
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        if v.get_uint("v") != Some(1) {
            return Err(err());
        }
        let b32 = |key: &str| -> GroupResult<[u8; 32]> {
            let x = v.get_bytes(key).ok_or_else(err)?;
            if x.len() != 32 {
                return Err(err());
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(x);
            Ok(out)
        };
        let secret32 = |item: &Value, key: &str| -> GroupResult<Zeroizing<[u8; 32]>> {
            let x = item.get_bytes(key).ok_or_else(err)?;
            if x.len() != 32 {
                return Err(err());
            }
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(x);
            Ok(out)
        };
        let seed = secret32(&v, "own_seed")?;
        let own_ck = secret32(&v, "own_chain_key")?;
        let own_iter = v.get_uint("own_iteration").ok_or_else(err)?;
        let members = member_list_decode(v.get("members").ok_or_else(err)?)?;
        let mut peer_chains = std::collections::HashMap::new();
        let peers = v.get("peers").and_then(|x| x.as_array()).ok_or_else(err)?;
        for item in peers {
            let acc = account_bytes(item, "account")?;
            let dev = device_bytes(item, "device")?;
            // 名簿外の受信チェーンは読み飛ばす。旧版では同一エポックの名簿差し替えで
            // 残骸のチェーンが溜まりえたため、拒否ではなく整理して読み込む。
            if !members.iter().any(|m| m.account == acc && m.device == dev) {
                continue;
            }
            let ck = secret32(item, "chain_key")?;
            let iter = item.get_uint("iteration").ok_or_else(err)?;
            let mut skipped = Vec::new();
            if let Some(arr) = item.get("skipped").and_then(|x| x.as_array()) {
                if arr.len() > crate::chain::MAX_SKIPPED {
                    return Err(err());
                }
                for sk in arr {
                    let i = sk.get_uint("i").ok_or_else(err)?;
                    skipped.push((i, secret32(sk, "s")?));
                }
            }
            // 新形式はコミットメントのみ。旧形式(シードを保存していた)は
            // 読み込み時にコミットメントへ変換し、シード自体は保持しない。
            let commitment = match (item.get_bytes("seed_commitment"), item.get_bytes("seed")) {
                (Some(c), _) if c.len() == 32 => {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(c);
                    out
                }
                (None, Some(sb)) if sb.len() == 32 => {
                    let mut s32 = Zeroizing::new([0u8; 32]);
                    s32.copy_from_slice(sb);
                    crate::chain::seed_commitment(&s32)
                }
                // 最古形式: シード未記録。チェーン鍵で代用(限界は既知)。
                (None, None) => crate::chain::seed_commitment(&ck),
                _ => return Err(err()),
            };
            peer_chains.insert(
                (acc, dev),
                crate::chain::ReceiverChain::import(&ck, iter, skipped, commitment)?,
            );
        }
        // 名簿の部分集合なので MAX_GROUP_MEMBERS 以下(防御的に再検査)。
        if peer_chains.len() > MAX_GROUP_MEMBERS {
            return Err(err());
        }
        let mut pending_creator_distributions = Vec::new();
        if let Some(arr) = v
            .get("pending_creator_distributions")
            .and_then(|x| x.as_array())
        {
            if arr.len() > MAX_PENDING_CREATOR_DISTRIBUTIONS {
                return Err(err());
            }
            for item in arr {
                pending_creator_distributions.push(decode_pending_distribution(item)?);
            }
        }
        Ok(GroupSession {
            group_id: b32("group")?,
            epoch: v.get_uint("epoch").ok_or_else(err)?,
            creator: b32("creator")?,
            own_account: b32("own_account")?,
            own_device: device_bytes(&v, "own_device")?,
            members,
            own_chain: crate::chain::SenderChain::import(&seed, own_iter, &own_ck),
            peer_chains,
            // 旧版スナップショットには検証状態が無い。既存の正規グループを
            // 隔離して使えなくしないよう検証済みとして読み込む(未関連付けの
            // 印がクライアント側の別フィールドに残っていればそちらで隔離される)。
            creator_verified: v
                .get_uint("creator_verified")
                .map(|x| x != 0)
                .unwrap_or(true),
            quarantine_accepted: v
                .get_uint("quarantine_accepted")
                .map(|x| x != 0)
                .unwrap_or(false),
            pending_creator_distributions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kamelio_core::account::Account;

    fn accounts() -> (Account, Account, Account) {
        (
            Account::create(1000).unwrap().account,
            Account::create(1000).unwrap().account,
            Account::create(1000).unwrap().account,
        )
    }

    fn entry_of(a: &Account) -> MemberEntry {
        MemberEntry {
            account: a.account_id(),
            device: a.device().device_id(),
            device_vk: a.device().verifying_key().to_bytes(),
        }
    }

    /// alice が bob を含む名簿でグループを作り、bob が参加するところまで。
    fn alice_creates_with_bob() -> (GroupSession, GroupSession, Account, Account) {
        let alice = Account::create(1000).unwrap().account;
        let bob = Account::create(1000).unwrap().account;
        let mut alice_gs = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        // 名簿に bob を入れて初期配布(エポックを進めないよう直接 push)。
        alice_gs.members.push(entry_of(&bob));
        let dist = alice_gs.distribution_for_self();
        let bob_gs = GroupSession::join(
            &dist,
            bob.account_id(),
            bob.device().device_id(),
        )
        .expect("bob joins");
        (alice_gs, bob_gs, alice, bob)
    }

    #[test]
    fn same_epoch_roster_churn_does_not_accumulate_chains() {
        // 作成者が同一エポックで名簿の端末を入れ替え続けても、名簿外の
        // 受信チェーンは破棄され、状態は名簿の大きさで頭打ちになる。
        let (mut alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let sk = alice.device().signing_key();
        let base = alice_gs.members.clone();
        for _ in 0..10 {
            // 新しい「端末」を名簿に載せた同エポックの配布を、その端末の
            // 署名なしで適用できる経路(作成者の名簿更新 + シード配布)を再現する。
            let fake = Account::create(1000).unwrap().account;
            let mut roster = base.clone();
            roster.push(entry_of(&fake));
            alice_gs.members = roster.clone();
            let mut dist = alice_gs.distribution_for_self();
            dist.roster = roster;
            // 同一エポック内での名簿差し替えは EpochMismatch で拒否される。
            assert!(matches!(
                bob_gs.apply_distribution(&dist),
                Err(GroupError::EpochMismatch { .. })
            ));
            let mut seed_dist = dist.clone();
            seed_dist.sender = fake.account_id();
            seed_dist.sender_device = fake.device().device_id();
            seed_dist.roster_only = false;
            let _ = bob_gs.apply_distribution(&seed_dist);
        }
        assert!(bob_gs.peer_chains.len() <= bob_gs.members.len());
        let _ = sk;
        // 復元時も peers の件数は名簿上限を超えない。
        let exported = bob_gs.export().unwrap();
        assert!(GroupSession::import(&exported).is_ok());
    }

    #[test]
    fn add_member_rejects_malformed_vk() {
        let (mut alice_gs, _bob_gs, _alice, _bob) = alice_creates_with_bob();
        let bad = MemberEntry {
            account: [7u8; 32],
            device: [8u8; 16],
            device_vk: vec![1, 2, 3],
        };
        assert!(alice_gs.add_member(bad).is_err());
        // 正しい鍵なら追加でき、エクスポートは読み戻せる。
        let ok = Account::create(1000).unwrap().account;
        alice_gs.add_member(entry_of(&ok)).unwrap();
        assert!(GroupSession::import(&alice_gs.export().unwrap()).is_ok());
    }

    #[test]
    fn oversized_or_malformed_roster_rejected() {
        // 名簿は未信頼入力: 人数上限超過・不正な鍵長は拒否する。
        let one = |vk_len: usize| {
            Value::map(vec![
                ("account", Value::bytes(vec![1u8; 32])),
                ("device", Value::bytes(vec![2u8; 16])),
                ("vk", Value::bytes(vec![3u8; vk_len])),
            ])
        };
        let good_acc = Account::create(1000).unwrap().account;
        let ok = member_list_encode(&[entry_of(&good_acc)]);
        assert!(member_list_decode(&ok).is_ok());
        let bad_vk = Value::Array(vec![one(1024 * 1024)]);
        assert!(member_list_decode(&bad_vk).is_err());
        let too_many = Value::Array(
            (0..=MAX_GROUP_MEMBERS)
                .map(|_| one(kamelio_core::hybrid::HYBRID_VK_LEN))
                .collect(),
        );
        assert!(member_list_decode(&too_many).is_err());
    }

    #[test]
    fn duplicate_distribution_does_not_reset_chain() {
        // 回帰テスト(BUG-5): 同じチェーンシードの配布が重複して届いても、
        // 進行済みの受信チェーンを初期化してはならない。
        // 初期化されると消費済みメッセージの再復号(リプレイ)が可能になる。
        // store-and-forward 配送は at-least-once なので重複は通常経路。
        let (mut alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let sk = alice.device().signing_key();
        let m0 = alice_gs.encrypt(b"m0", sk).unwrap();
        let m1 = alice_gs.encrypt(b"m1", sk).unwrap();
        let m2 = alice_gs.encrypt(b"m2", sk).unwrap();
        // bob は m0, m1 を消費し、チェーンは iteration 2 まで進む。
        assert_eq!(&*bob_gs.decrypt(&m0).unwrap(), b"m0");
        assert_eq!(&*bob_gs.decrypt(&m1).unwrap(), b"m1");
        // 同じ配布が重複到着(store-and-forward の再送)。
        let dist = alice_gs.distribution_for_self();
        bob_gs
            .apply_distribution(&dist)
            .expect("duplicate distribution is a no-op, not an error");
        // チェーンがリセットされていなければ、次の新規メッセージは復号できる。
        assert_eq!(
            &*bob_gs.decrypt(&m2).unwrap(),
            b"m2",
            "chain must continue after duplicate distribution"
        );
        // そして消費済みの m0 は二度と復号できない(リプレイ不可)。
        assert!(
            bob_gs.decrypt(&m0).is_err(),
            "consumed message must not be re-decryptable after duplicate distribution"
        );
    }

    fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn receiver_export_does_not_retain_peer_seed() {
        // 前方秘匿性: 受信側の永続化状態から送信者の初期シードを復元できては
        // ならない(シードがあればエポック内の全メッセージ鍵を再導出できる)。
        let (mut alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let sk = alice.device().signing_key();
        let alice_seed = *alice_gs.own_chain.seed();
        let m0 = alice_gs.encrypt(b"past", sk).unwrap();
        assert_eq!(&*bob_gs.decrypt(&m0).unwrap(), b"past");
        let exported = bob_gs.export().unwrap();
        assert!(
            !contains_subslice(&exported, &alice_seed),
            "receiver snapshot must not contain the sender's initial seed"
        );
        // 復元後も重複配布の検出(BUG-5 の防御)は機能する。
        let mut restored = GroupSession::import(&exported).unwrap();
        let dist = alice_gs.distribution_for_self();
        restored.apply_distribution(&dist).unwrap();
        assert!(
            restored.decrypt(&m0).is_err(),
            "duplicate distribution after restore must not reset the chain"
        );
        let m1 = alice_gs.encrypt(b"next", sk).unwrap();
        assert_eq!(&*restored.decrypt(&m1).unwrap(), b"next");
    }

    #[test]
    fn legacy_export_with_seed_is_converted_to_commitment() {
        // 旧形式(受信チェーンのシードを保存)を読み込んでも、シードは保持せず
        // コミットメントに変換され、重複配布の検出が維持される。
        let (mut alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let sk = alice.device().signing_key();
        let alice_seed = *alice_gs.own_chain.seed();
        let m0 = alice_gs.encrypt(b"m0", sk).unwrap();
        bob_gs.decrypt(&m0).unwrap();
        let exported = bob_gs.export().unwrap();
        // seed_commitment を旧形式の seed に差し替える。
        let v = kamelio_cbor::decode(&exported).unwrap();
        let legacy = match v {
            Value::Map(entries) => Value::map(
                entries
                    .into_iter()
                    .map(|(k, val)| {
                        if k == "peers" {
                            let peers = val
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|p| match p {
                                    Value::Map(pe) => Value::map(
                                        pe.iter()
                                            .map(|(pk, pv)| {
                                                if pk == "seed_commitment" {
                                                    ("seed".to_string(), Value::bytes(alice_seed.to_vec()))
                                                } else {
                                                    (pk.clone(), pv.clone())
                                                }
                                            })
                                            .collect(),
                                    ),
                                    other => other.clone(),
                                })
                                .collect();
                            (k, Value::Array(peers))
                        } else {
                            (k, val)
                        }
                    })
                    .collect(),
            ),
            _ => panic!("map"),
        };
        let legacy_bytes = kamelio_cbor::encode(&legacy).unwrap();
        let mut restored = GroupSession::import(&legacy_bytes).unwrap();
        // 再エクスポートにシードが残らない。
        let re = restored.export().unwrap();
        assert!(!contains_subslice(&re, &alice_seed));
        // 重複配布の検出は維持。
        restored
            .apply_distribution(&alice_gs.distribution_for_self())
            .unwrap();
        assert!(restored.decrypt(&m0).is_err());
    }

    #[test]
    fn replayed_distribution_after_progress_preserves_consumption() {
        // より直接的な downgrade 再現: 配布の再適用後に、
        // 消費済みメッセージの暗号文を再送しても復号されないこと。
        let (mut alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let sk = alice.device().signing_key();
        let m0 = alice_gs.encrypt(b"secret", sk).unwrap();
        assert_eq!(&*bob_gs.decrypt(&m0).unwrap(), b"secret");
        // 攻撃者(または混乱した配送層)が初期配布と m0 を再送する。
        let dist = alice_gs.distribution_for_self();
        bob_gs.apply_distribution(&dist).ok();
        assert!(
            bob_gs.decrypt(&m0).is_err(),
            "replayed ciphertext must be rejected"
        );
    }

    #[test]
    fn non_creator_distribution_has_empty_roster() {
        // メンバー(非作成者)のシード配布は名簿を載せない。
        // 載せると、招待より先に届いた受信者がメンバーを作成者と
        // 誤認して join しうる(権威の混同)。
        let (alice_gs, bob_gs, _alice, _bob) = alice_creates_with_bob();
        drop(alice_gs);
        let dist = bob_gs.distribution_for_self();
        assert!(
            dist.roster.is_empty(),
            "non-creator distribution must not carry a roster"
        );
    }

    #[test]
    fn creator_distribution_carries_roster() {
        let (alice_gs, _bob_gs, _alice, _bob) = alice_creates_with_bob();
        let dist = alice_gs.distribution_for_self();
        assert!(
            !dist.roster.is_empty(),
            "creator distribution must carry the roster for invitations"
        );
    }

    #[test]
    fn join_rejects_distribution_without_creator_in_roster() {
        // 作成者(=配布の送信者)が名簿にいない配布での join は拒否。
        let alice = Account::create(1000).unwrap().account;
        let bob = Account::create(1000).unwrap().account;
        let alice_gs = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        let mut dist = alice_gs.distribution_for_self();
        // bob を入れるが alice(作成者=送信者)を外した偽名簿。
        dist.roster = vec![entry_of(&bob)];
        assert!(matches!(
            GroupSession::join(&dist, bob.account_id(), bob.device().device_id()),
            Err(GroupError::Unauthorized)
        ));
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let (mut alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let msg = alice_gs
            .encrypt(b"group hello", alice.device().signing_key())
            .unwrap();
        let plaintext = bob_gs.decrypt(&msg).unwrap();
        assert_eq!(plaintext.as_slice(), b"group hello");
    }

    #[test]
    fn out_of_order_group_messages() {
        let (mut alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let sk = alice.device().signing_key();
        let m0 = alice_gs.encrypt(b"m0", sk).unwrap();
        let m1 = alice_gs.encrypt(b"m1", sk).unwrap();
        let m2 = alice_gs.encrypt(b"m2", sk).unwrap();
        // 逆順で受信してもすべて復号できる。
        assert_eq!(&*bob_gs.decrypt(&m2).unwrap(), b"m2");
        assert_eq!(&*bob_gs.decrypt(&m0).unwrap(), b"m0");
        assert_eq!(&*bob_gs.decrypt(&m1).unwrap(), b"m1");
    }

    #[test]
    fn distribution_signed_roundtrip_and_forgery() {
        let alice = Account::create(1000).unwrap().account;
        let eve = Account::create(1000).unwrap().account;
        let gs = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        let dist = gs.distribution_for_self();
        let signed = dist
            .encode_signed(alice.device().signing_key())
            .unwrap();
        // 正当な鍵では検証できる。
        DistributionMessage::decode_signed(&signed, &alice.device().verifying_key())
            .unwrap();
        // 別の鍵では失敗する。
        assert!(matches!(
            DistributionMessage::decode_signed(&signed, &eve.device().verifying_key()),
            Err(GroupError::InvalidSignature)
        ));
    }

    #[test]
    fn impersonation_rejected() {
        let (alice_gs, mut bob_gs, alice, bob) = alice_creates_with_bob();
        drop(alice_gs);
        // alice の sender/device を名乗りつつ bob の鍵で署名した偽装メッセージ。
        let mut evil = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        evil.group_id = bob_gs.group_id;
        evil.epoch = bob_gs.epoch;
        evil.members = bob_gs.members().to_vec();
        let forged = evil
            .encrypt(b"i am alice", bob.device().signing_key())
            .unwrap();
        assert!(matches!(
            bob_gs.decrypt(&forged),
            Err(GroupError::InvalidSignature)
        ));
    }

    #[test]
    fn epoch_advance_invalidates_old_messages() {
        let (mut alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let old = alice_gs
            .encrypt(b"before rotation", alice.device().signing_key())
            .unwrap();
        // 作成者がメンバー追加→削除でエポックを進める。
        let carol = Account::create(1000).unwrap().account;
        alice_gs.add_member(entry_of(&carol)).unwrap();
        alice_gs
            .remove_member(&carol.account_id(), &carol.device().device_id())
            .unwrap();
        // bob は roster_only 配布で新エポックを学ぶ。
        let roster_dist = alice_gs.roster_update_distribution();
        let signed = roster_dist
            .encode_signed(alice.device().signing_key())
            .unwrap();
        let decoded =
            DistributionMessage::decode_signed(&signed, &alice.device().verifying_key())
                .unwrap();
        bob_gs.apply_distribution(&decoded).unwrap();
        // 旧エポックのメッセージは拒否される。
        assert!(matches!(
            bob_gs.decrypt(&old),
            Err(GroupError::EpochMismatch { .. })
        ));
    }

    #[test]
    fn evicted_member_cannot_read_after_removal() {
        let alice = Account::create(1000).unwrap().account;
        let bob = Account::create(1000).unwrap().account;
        let carol = Account::create(1000).unwrap().account;
        let mut alice_gs = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        alice_gs.members.push(entry_of(&bob));
        alice_gs.members.push(entry_of(&carol));
        let dist = alice_gs.distribution_for_self();
        let mut carol_gs = GroupSession::join(
            &dist,
            carol.account_id(),
            carol.device().device_id(),
        )
        .unwrap();

        // carol を追放:エポックが進み、新シードは carol には配らない。
        alice_gs
            .remove_member(&carol.account_id(), &carol.device().device_id())
            .unwrap();
        let new_msg = alice_gs
            .encrypt(b"after eviction", alice.device().signing_key())
            .unwrap();
        // carol がロースター更新を受け取ると、自分の追放を検出する。
        let roster_dist = alice_gs.roster_update_distribution();
        let signed = roster_dist
            .encode_signed(alice.device().signing_key())
            .unwrap();
        let decoded =
            DistributionMessage::decode_signed(&signed, &alice.device().verifying_key())
                .unwrap();
        let removed = carol_gs.apply_distribution(&decoded).unwrap();
        assert!(removed.is_some(), "carol should detect self-removal");
        // 追放後のメッセージは復号できない(新チェーンシードを知らない)。
        assert!(carol_gs.decrypt(&new_msg).is_err());
    }

    #[test]
    fn non_member_chain_rejected() {
        let alice = Account::create(1000).unwrap().account;
        let bob = Account::create(1000).unwrap().account;
        let eve = Account::create(1000).unwrap().account;
        let mut alice_gs = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        alice_gs.members.push(entry_of(&bob));
        let dist = alice_gs.distribution_for_self();
        let mut bob_gs = GroupSession::join(
            &dist,
            bob.account_id(),
            bob.device().device_id(),
        )
        .unwrap();
        // eve は名簿にいないので、彼女のチェーン配布は拒否される。
        let eve_session = GroupSession::create(
            eve.account_id(),
            eve.device().device_id(),
            &eve.device().verifying_key().to_bytes(),
        );
        let mut eve_dist = eve_session.distribution_for_self();
        eve_dist.group_id = alice_gs.group_id; // 同じグループを名乗る
        assert!(matches!(
            bob_gs.apply_distribution(&eve_dist),
            Err(GroupError::UnknownGroupOrSender)
        ));
    }

    #[test]
    fn members_cannot_modify_roster() {
        let (_alice_gs, mut bob_gs, _alice, bob) = alice_creates_with_bob();
        let carol = Account::create(1000).unwrap().account;
        // bob(非作成者)はメンバーを追加できない。
        assert!(matches!(
            bob_gs.add_member(entry_of(&carol)),
            Err(GroupError::Unauthorized)
        ));
        assert!(matches!(
            bob_gs.remove_member(&bob.account_id(), &bob.device().device_id()),
            Err(GroupError::Unauthorized) | Err(GroupError::SelfTargeted)
        ));
    }

    #[test]
    fn non_creator_future_epoch_distribution_rejected() {
        let (mut alice_gs, bob_gs, _alice, _bob) = alice_creates_with_bob();
        let mut forged = bob_gs.distribution_for_self();
        forged.epoch = alice_gs.epoch + 1;
        assert!(matches!(
            alice_gs.apply_distribution(&forged),
            Err(GroupError::EpochMismatch { .. })
        ));
    }

    #[test]
    fn same_epoch_different_seed_overwrite_rejected() {
        let (alice_gs, mut bob_gs, _alice, _bob) = alice_creates_with_bob();
        let mut dist = alice_gs.distribution_for_self();
        dist.seed = Zeroizing::new([0x42u8; 32]);
        assert!(matches!(
            bob_gs.apply_distribution(&dist),
            Err(GroupError::IterationRollback)
        ));
    }

    #[test]
    fn duplicate_member_and_missing_creator_rejected_without_corruption() {
        let (alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let orig_epoch = bob_gs.epoch;
        let orig_len = bob_gs.members.len();

        // 1. 作成者を名簿から欠落させた更新は失敗し、状態が破損しない。
        let mut bad = alice_gs.roster_update_distribution();
        bad.epoch += 1;
        bad.roster.retain(|m| m.account != alice.account_id());
        assert!(matches!(
            bob_gs.apply_distribution(&bad),
            Err(GroupError::Unauthorized)
        ));
        assert_eq!(bob_gs.epoch, orig_epoch);
        assert_eq!(bob_gs.members.len(), orig_len);

        // 2. 重複エントリを含む名簿のデコードは拒否。
        let mut dup = alice_gs.distribution_for_self();
        dup.roster.push(dup.roster[0].clone());
        let signed = dup.encode_signed(alice.device().signing_key()).unwrap();
        assert!(
            DistributionMessage::decode_signed(&signed, &alice.device().verifying_key()).is_err()
        );
    }

    fn synthetic_entry(account: AccountId) -> MemberEntry {
        let dk = kamelio_core::keys::DeviceKeys::generate(1000);
        let pk = dk.public_keys();
        MemberEntry {
            account,
            device: pk.device_id(),
            device_vk: pk.verify.to_bytes(),
        }
    }

    fn fill_group_to(gs: &mut GroupSession, total: usize, seed_account: &Account) {
        assert!(total <= MAX_GROUP_MEMBERS);
        while gs.members.len() < total {
            gs.members.push(synthetic_entry(seed_account.account_id()));
        }
    }

    fn batch_entries(seed_account: &Account, count: usize, _salt: u8) -> Vec<MemberEntry> {
        (0..count)
            .map(|_| synthetic_entry(seed_account.account_id()))
            .collect()
    }

    #[test]
    fn batch_invite_at_29_of_32_accepts_exact_capacity() {
        let alice = Account::create(1000).unwrap().account;
        let filler = Account::create(1000).unwrap().account;
        let invited = Account::create(1000).unwrap().account;
        let mut gs = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        fill_group_to(&mut gs, 29, &filler);
        let entries = batch_entries(&invited, 3, 0x29);
        assert_eq!(gs.add_members(&entries).unwrap(), 3);
        assert_eq!(gs.members.len(), 32);
    }

    #[test]
    fn batch_invite_at_30_of_32_rejects_without_partial_roster_change() {
        let alice = Account::create(1000).unwrap().account;
        let filler = Account::create(1000).unwrap().account;
        let invited = Account::create(1000).unwrap().account;
        let mut gs = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        fill_group_to(&mut gs, 30, &filler);
        let epoch = gs.epoch;
        let roster = gs.members.clone();
        let entries = batch_entries(&invited, 3, 0x30);
        assert!(matches!(
            gs.add_members(&entries),
            Err(GroupError::CapacityExceeded)
        ));
        assert_eq!(gs.members, roster);
        assert_eq!(gs.epoch, epoch);
    }

    #[test]
    fn batch_invite_at_32_of_32_rejects_without_partial_roster_change() {
        let alice = Account::create(1000).unwrap().account;
        let filler = Account::create(1000).unwrap().account;
        let invited = Account::create(1000).unwrap().account;
        let mut gs = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        fill_group_to(&mut gs, 32, &filler);
        let epoch = gs.epoch;
        let roster = gs.members.clone();
        let entries = batch_entries(&invited, 1, 0x32);
        assert!(matches!(
            gs.add_members(&entries),
            Err(GroupError::CapacityExceeded)
        ));
        assert_eq!(gs.members, roster);
        assert_eq!(gs.epoch, epoch);
    }

    #[test]
    fn non_creator_roster_update_has_empty_roster() {
        // 非作成者は名簿更新用の配布にフル名簿を載せられない。
        // 載せると、招待より先に届いた受信者が非作成者を偽の作成者として
        // 参加させられる(招待の毒化)。
        let (alice_gs, bob_gs, _alice, _bob) = alice_creates_with_bob();
        let creator_dist = alice_gs.roster_update_distribution();
        assert_eq!(creator_dist.roster.len(), alice_gs.members.len());
        let member_dist = bob_gs.roster_update_distribution();
        assert!(
            member_dist.roster.is_empty(),
            "non-creator roster update must not carry a roster"
        );
    }

    #[test]
    fn join_rejects_roster_only_distribution() {
        // roster_only 配布にはチェーンシードが無く、名簿を署名した送信者を
        // 作成者として参加させる根拠にならない。
        let alice = Account::create(1000).unwrap().account;
        let bob = Account::create(1000).unwrap().account;
        let mut alice_gs = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        alice_gs.members.push(entry_of(&bob));
        let mut dist = alice_gs.roster_update_distribution();
        dist.roster = alice_gs.members.clone();
        assert!(matches!(
            GroupSession::join(&dist, bob.account_id(), bob.device().device_id()),
            Err(GroupError::Unauthorized)
        ));
    }

    #[test]
    fn quarantined_session_rejects_creator_updates_and_messages_until_verified() {
        let (mut alice_gs, mut bob_gs, alice, bob) = alice_creates_with_bob();
        bob_gs.mark_creator_unverified();
        assert!(bob_gs.is_quarantined());
        assert!(!bob_gs.is_creator_verified());

        // 未検証の間は送受信もしない(偽の名簿上の送信者を信用しない)。
        let msg = alice_gs
            .encrypt(b"before verify", alice.device().signing_key())
            .unwrap();
        assert!(matches!(
            bob_gs.decrypt(&msg),
            Err(GroupError::Unauthorized)
        ));
        assert!(matches!(
            bob_gs.encrypt(b"hello", bob.device().signing_key()),
            Err(GroupError::Unauthorized)
        ));

        // 未検証の間は作成者からのエポック更新・名簿更新を受理しない。
        let carol = Account::create(1000).unwrap().account;
        alice_gs.add_member(entry_of(&carol)).unwrap();
        assert_eq!(alice_gs.epoch, 2);
        let roster_update = alice_gs.roster_update_distribution();
        assert!(matches!(
            bob_gs.apply_distribution(&roster_update),
            Err(GroupError::Unauthorized)
        ));
        assert_eq!(bob_gs.epoch, 1);
        assert_eq!(bob_gs.members.len(), 2);

        // 検証後は通常どおり名簿更新・シード配布・送受信できる。
        bob_gs.mark_creator_verified();
        assert!(bob_gs.is_creator_verified());
        assert!(!bob_gs.is_quarantined());
        bob_gs.apply_distribution(&roster_update).unwrap();
        assert_eq!(bob_gs.epoch, 2);
        assert_eq!(bob_gs.members.len(), 3);
        let seed = alice_gs.distribution_for_self();
        bob_gs.apply_distribution(&seed).unwrap();
        let msg = alice_gs
            .encrypt(b"after verify", alice.device().signing_key())
            .unwrap();
        assert_eq!(&*bob_gs.decrypt(&msg).unwrap(), b"after verify");
    }

    #[test]
    fn spoofed_own_creator_quarantine_blocks_authority_and_roster_output() {
        // 被害者自身のアカウントを作成名義に使う成り済ましでも、検証までは
        // 作成者権限もフル名簿の配布も与えない。
        let victim = Account::create(1000).unwrap().account;
        let attacker = Account::create(1000).unwrap().account;
        let mut gs = GroupSession::create(
            victim.account_id(),
            attacker.device().device_id(),
            &attacker.device().verifying_key().to_bytes(),
        );
        gs.members.push(entry_of(&victim));
        assert!(gs.is_own_creator());
        gs.mark_creator_unverified();
        assert!(gs.roster_update_distribution().roster.is_empty());
        assert!(gs.distribution_for_self().roster.is_empty());
        let extra = Account::create(1000).unwrap().account;
        assert!(matches!(
            gs.add_member(entry_of(&extra)),
            Err(GroupError::Unauthorized)
        ));
        assert!(matches!(
            gs.add_members(&[entry_of(&extra)]),
            Err(GroupError::Unauthorized)
        ));
        assert!(matches!(
            gs.remove_member(&victim.account_id(), &victim.device().device_id()),
            Err(GroupError::Unauthorized)
        ));
        assert!(matches!(
            gs.dissolve_distribution(),
            Err(GroupError::Unauthorized)
        ));
        gs.mark_creator_verified();
        assert!(!gs.roster_update_distribution().roster.is_empty());
        assert!(!gs.distribution_for_self().roster.is_empty());
    }

    #[test]
    fn quarantine_state_survives_export_and_old_export_defaults_verified() {
        let (_alice_gs, mut bob_gs, _alice, _bob) = alice_creates_with_bob();
        bob_gs.mark_creator_unverified();
        bob_gs.set_quarantine_accepted(true);
        let restored = GroupSession::import(&bob_gs.export().unwrap()).unwrap();
        assert!(restored.is_quarantined());
        assert!(restored.is_quarantine_accepted());

        // 旧スナップショット(検証状態のキーが無い)は検証済みとして読み込む。
        let exported = bob_gs.export().unwrap();
        let legacy = match kamelio_cbor::decode(&exported).unwrap() {
            Value::Map(entries) => Value::map(
                entries
                    .into_iter()
                    .filter(|(k, _)| k != "creator_verified" && k != "quarantine_accepted")
                    .collect(),
            ),
            _ => panic!("map"),
        };
        let legacy_bytes = kamelio_cbor::encode(&legacy).unwrap();
        let restored = GroupSession::import(&legacy_bytes).unwrap();
        assert!(restored.is_creator_verified());
        assert!(!restored.is_quarantine_accepted());
    }

    #[test]
    fn quarantined_creator_update_buffers_and_replays_after_verification() {
        let (mut alice_gs, mut bob_gs, alice, bob) = alice_creates_with_bob();
        bob_gs.mark_creator_unverified();
        let carol = Account::create(1000).unwrap().account;
        alice_gs.add_member(entry_of(&carol)).unwrap();
        assert_eq!(alice_gs.epoch, 2);

        // 隔離中に作成者から名簿更新と新しいシードが届いても状態には適用されない。
        let roster_update = alice_gs.roster_update_distribution();
        let seed_update = alice_gs.distribution_for_self();
        assert!(matches!(
            bob_gs.apply_distribution(&roster_update),
            Err(GroupError::Unauthorized)
        ));
        assert!(matches!(
            bob_gs.apply_distribution(&seed_update),
            Err(GroupError::Unauthorized)
        ));
        assert_eq!(bob_gs.epoch, 1);
        assert_eq!(bob_gs.members.len(), 2);
        assert_eq!(bob_gs.pending_creator_distribution_count(), 2);

        // 検証完了で保留分が到着順に再生され、最新の名簿・エポックになる。
        assert!(!bob_gs.mark_creator_verified());
        assert_eq!(bob_gs.epoch, 2);
        assert_eq!(bob_gs.members.len(), 3);
        assert_eq!(bob_gs.pending_creator_distribution_count(), 0);

        // 新しいエポックで参加側が配るシードは作成者に受理され、復号できる。
        let bob_seed = bob_gs.distribution_for_self();
        assert_eq!(bob_seed.epoch, 2);
        alice_gs.apply_distribution(&bob_seed).unwrap();
        let msg = bob_gs
            .encrypt(b"after verify", bob.device().signing_key())
            .unwrap();
        assert_eq!(&*alice_gs.decrypt(&msg).unwrap(), b"after verify");
        let _ = alice;
    }

    #[test]
    fn buffered_creator_distributions_survive_export_import() {
        let (alice_gs, mut bob_gs, _alice, _bob) = alice_creates_with_bob();
        bob_gs.mark_creator_unverified();
        let extra = Account::create(1000).unwrap().account;
        let mut alice_gs = alice_gs;
        alice_gs.add_member(entry_of(&extra)).unwrap();
        let update = alice_gs.roster_update_distribution();
        assert!(matches!(
            bob_gs.apply_distribution(&update),
            Err(GroupError::Unauthorized)
        ));
        let mut restored = GroupSession::import(&bob_gs.export().unwrap()).unwrap();
        assert!(restored.is_quarantined());
        assert_eq!(restored.pending_creator_distribution_count(), 1);
        assert!(!restored.mark_creator_verified());
        assert_eq!(restored.epoch, 2);
        assert_eq!(restored.members.len(), 3);
    }

    #[test]
    fn triad_accounts_helper_unused_warning_silencer() {
        let _ = accounts();
    }

    #[test]
    fn distribution_rejects_dense_unknown_cbor_arrays() {
        let alice = Account::create(1000).unwrap().account;
        let gs = GroupSession::create(
            alice.account_id(),
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        // 通常の配布は従来どおり読める。
        let normal_signed = gs
            .distribution_for_self()
            .encode_signed(alice.device().signing_key())
            .unwrap();
        assert!(DistributionMessage::peek_sender(&normal_signed).is_ok());
        assert!(
            DistributionMessage::decode_signed(&normal_signed, &alice.device().verifying_key())
                .is_ok()
        );

        let dense = || Value::Array((1000u64..5096).map(Value::Uint).collect());

        // 1) 内側 body の未知キーに密な配列を混ぜた場合。
        let mut body_fields = vec![
            ("v", Value::Uint(1)),
            ("group", Value::bytes(gs.group_id.to_vec())),
            ("epoch", Value::Uint(1)),
            ("sender", Value::bytes(alice.account_id().to_vec())),
            ("sender_device", Value::bytes(alice.device().device_id().to_vec())),
            ("seed", Value::bytes(vec![1u8; 32])),
            ("roster_only", Value::Uint(0)),
            ("roster", member_list_encode(&[entry_of(&alice)])),
        ];
        body_fields.push(("dense", dense()));
        let body =
            kamelio_cbor::encode_secret(&Zeroizing::new(Value::map(body_fields))).unwrap();
        // 信頼済みデコードなら読める大きさ(未信頼の厳格予算だけが拒否する)。
        assert!(kamelio_cbor::decode_secret_with_limits(
            &body,
            body.len().max(1024),
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )
        .is_ok());
        let sig = alice
            .device()
            .signing_key()
            .sign(LABEL_DISTRIBUTION, &body)
            .unwrap();
        let signed = kamelio_cbor::encode_secret(&Zeroizing::new(Value::map(vec![
            ("body", Value::bytes(body.to_vec())),
            ("sig", Value::bytes(sig.to_bytes())),
        ])))
        .unwrap();
        assert!(DistributionMessage::peek_sender(&signed).is_err());
        assert!(
            DistributionMessage::decode_signed(&signed, &alice.device().verifying_key()).is_err()
        );

        // 2) 外側エンベロープの未知キーに密な配列を混ぜた場合。
        let body = gs.distribution_for_self().encode_body().unwrap();
        let sig = alice
            .device()
            .signing_key()
            .sign(LABEL_DISTRIBUTION, &body)
            .unwrap();
        let signed_outer = kamelio_cbor::encode_secret(&Zeroizing::new(Value::map(vec![
            ("body", Value::bytes(body.to_vec())),
            ("sig", Value::bytes(sig.to_bytes())),
            ("dense", dense()),
        ])))
        .unwrap();
        assert!(DistributionMessage::peek_sender(&signed_outer).is_err());
        assert!(DistributionMessage::decode_signed(
            &signed_outer,
            &alice.device().verifying_key()
        )
        .is_err());
    }
}
