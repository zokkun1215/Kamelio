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

/// v1 のグループ人数上限(配布コストは O(n^2) で増える)。
pub const MAX_GROUP_MEMBERS: usize = 32;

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
    let mut out = Vec::new();
    for item in arr {
        out.push(MemberEntry {
            account: account_bytes(item, "account")?,
            device: device_bytes(item, "device")?,
            device_vk: item.get_bytes("vk").ok_or_else(err)?.to_vec(),
        });
    }
    Ok(out)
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
    pub seed: [u8; 32],
    pub roster_only: bool,
    /// 現在の名簿(作成者が権威)。
    pub roster: Vec<MemberEntry>,
}

impl DistributionMessage {
    fn encode_body(&self) -> GroupResult<Vec<u8>> {
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("group", Value::bytes(self.group_id.to_vec())),
            ("epoch", Value::Uint(self.epoch)),
            ("sender", Value::bytes(self.sender.to_vec())),
            ("sender_device", Value::bytes(self.sender_device.to_vec())),
            ("seed", Value::bytes(self.seed.to_vec())),
            ("roster_only", Value::Uint(self.roster_only as u64)),
            ("roster", member_list_encode(&self.roster)),
        ]))?)
    }

    /// 署名つきでエンコードする。
    pub fn encode_signed(&self, key: &HybridSigningKey) -> GroupResult<Vec<u8>> {
        let body = self.encode_body()?;
        let sig = key.sign(LABEL_DISTRIBUTION, &body)?;
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("body", Value::bytes(body)),
            ("sig", Value::bytes(sig.to_bytes())),
        ]))?)
    }

    /// デコードして署名検証する。`sender_vk` は自称 sender の検証鍵。
    pub fn decode_signed(bytes: &[u8], sender_vk: &HybridVerifyingKey) -> GroupResult<Self> {
        let err = || {
            GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
                "distribution",
            ))
        };
        let outer = kamelio_cbor::decode(bytes)?;
        let body = outer.get_bytes("body").ok_or_else(err)?;
        let sig_bytes = outer.get_bytes("sig").ok_or_else(err)?;
        let sig = HybridSignature::from_bytes(sig_bytes).map_err(GroupError::Core)?;
        sender_vk
            .verify(LABEL_DISTRIBUTION, body, &sig)
            .map_err(|_| GroupError::InvalidSignature)?;
        let v = kamelio_cbor::decode(body)?;
        if v.get_uint("v") != Some(1) {
            return Err(err());
        }
        let seed_b = v.get_bytes("seed").ok_or_else(err)?;
        if seed_b.len() != 32 {
            return Err(err());
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(seed_b);
        let mut group_id = [0u8; 32];
        let g = v.get_bytes("group").ok_or_else(err)?;
        if g.len() != 32 {
            return Err(err());
        }
        group_id.copy_from_slice(g);
        Ok(DistributionMessage {
            group_id,
            epoch: v.get_uint("epoch").ok_or_else(err)?,
            sender: account_bytes(&v, "sender")?,
            sender_device: device_bytes(&v, "sender_device")?,
            seed,
            roster_only: v.get_uint("roster_only") == Some(1),
            roster: member_list_decode(v.get("roster").ok_or_else(err)?)?,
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
        if !dist.roster.iter().any(|m| m.account == own_account && m.device == own_device) {
            return Err(GroupError::Unauthorized);
        }
        let mut peer_chains = std::collections::HashMap::new();
        if !dist.roster_only {
            peer_chains.insert(
                (dist.sender, dist.sender_device),
                ReceiverChain::from_seed(dist.seed),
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
        })
    }

    /// メンバー一覧。
    pub fn members(&self) -> &[MemberEntry] {
        &self.members
    }

    /// 自分の送信チェーンの配布メッセージを組み立てる。
    ///
    /// 新メンバー加入時や自分の参加直後に、他メンバーへ送る。
    pub fn distribution_for_self(&self) -> DistributionMessage {
        DistributionMessage {
            group_id: self.group_id,
            epoch: self.epoch,
            sender: self.own_account,
            sender_device: self.own_device,
            seed: self.own_chain.seed,
            roster_only: false,
            roster: self.members.clone(),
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
        if dist.group_id != self.group_id {
            return Err(GroupError::UnknownGroupOrSender);
        }
        if dist.epoch < self.epoch {
            return Err(GroupError::EpochMismatch {
                current: self.epoch,
                received: dist.epoch,
            });
        }
        let creator_update = dist.sender == self.creator;
        // 名簿更新は作成者のものだけ受理(§20 v1 の権威)。
        if creator_update && dist.epoch >= self.epoch {
            if dist.epoch > self.epoch {
                // エポックが進んだ: 受信チェーンは全破棄。各送信者の
                // 新しいチェーンシードが別途届くまで復号できない。
                self.peer_chains.clear();
                self.epoch = dist.epoch;
                // 自分も新しいチェーンに切り替える。
                self.own_chain = SenderChain::generate();
            }
            self.members = dist.roster.clone();
        }
        if !dist.roster_only {
            // 送信者が名簿にいる場合のみチェーンを受理。
            let known = self
                .members
                .iter()
                .any(|m| m.account == dist.sender && m.device == dist.sender_device);
            if !known {
                return Err(GroupError::UnknownGroupOrSender);
            }
            self.peer_chains.insert(
                (dist.sender, dist.sender_device),
                ReceiverChain::from_seed(dist.seed),
            );
        }
        // 自分が名簿から外れていないか確認。
        let still_member = self
            .members
            .iter()
            .any(|m| m.account == self.own_account && m.device == self.own_device);
        if !still_member {
            return Ok(Some(RemovedSelf));
        }
        Ok(None)
    }

    /// メンバー追加(作成者のみ)。エポックを進めて名簿を更新する。
    ///
    /// 呼び出し後、作成者は新名簿の roster_only 配布を全員に、
    /// 自分の新チェーンシードの配布を全員に送る必要がある。
    /// 新メンバーには初期参加用の配布(シードつき現名簿)を送る。
    pub fn add_member(&mut self, entry: MemberEntry) -> GroupResult<()> {
        if self.own_account != self.creator {
            return Err(GroupError::Unauthorized);
        }
        if self.members.len() >= MAX_GROUP_MEMBERS {
            return Err(GroupError::CapacityExceeded);
        }
        if self.members.iter().any(|m| m.account == entry.account && m.device == entry.device) {
            return Ok(()); // 既にメンバー
        }
        self.members.push(entry);
        self.bump_epoch();
        Ok(())
    }

    /// メンバー削除(作成者のみ)。エポックを進め、以降の鍵から外す。
    pub fn remove_member(&mut self, account: &AccountId, device: &DeviceId) -> GroupResult<()> {
        if self.own_account != self.creator {
            return Err(GroupError::Unauthorized);
        }
        if *account == self.own_account && *device == self.own_device {
            return Err(GroupError::SelfTargeted);
        }
        self.members
            .retain(|m| !(m.account == *account && m.device == *device));
        self.bump_epoch();
        Ok(())
    }

    fn bump_epoch(&mut self) {
        self.epoch += 1;
        self.peer_chains.clear();
        self.own_chain = SenderChain::generate();
    }

    /// 名簿更新通知用の配布メッセージ(作成者がメンバーに送る)。
    pub fn roster_update_distribution(&self) -> DistributionMessage {
        DistributionMessage {
            group_id: self.group_id,
            epoch: self.epoch,
            sender: self.own_account,
            sender_device: self.own_device,
            seed: [0u8; 32],
            roster_only: true,
            roster: self.members.clone(),
        }
    }

    /// グループにメッセージを送信する。
    ///
    /// 1 回の Camellia-256/GCM 暗号化で全メンバーに届く
    /// (ペアワイズではなく、同じ暗号文を各配送先に複製する)。
    pub fn encrypt(&mut self, plaintext: &[u8], key: &HybridSigningKey) -> GroupResult<Vec<u8>> {
        let (iteration, msg_key, nonce) = self.own_chain.next_message_key();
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
    pub fn decrypt(&mut self, bytes: &[u8]) -> GroupResult<Vec<u8>> {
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
        // 復号。
        let chain = self
            .peer_chains
            .get_mut(&(msg.sender, msg.sender_device))
            .ok_or(GroupError::UnknownGroupOrSender)?;
        let (key, nonce) = chain.message_key_for(msg.iteration)?;
        let aad = kamelio_cbor::encode(&Value::map(vec![
            ("group", Value::bytes(msg.group_id.to_vec())),
            ("epoch", Value::Uint(msg.epoch)),
            ("sender", Value::bytes(msg.sender.to_vec())),
            ("sender_device", Value::bytes(msg.sender_device.to_vec())),
            ("iteration", Value::Uint(msg.iteration)),
        ]))?;
        Ok(kamelio_crypto::aead::decrypt(&key, &nonce, &aad, &msg.ciphertext)?)
    }

    /// 状態を CBOR にエクスポートする(永続化用、秘密情報を含む)。
    ///
    /// 送信チェーン・受信チェーンのシードを含むため、平文で保存せず
    /// Vault 等で暗号化して保管すること。
    pub fn export(&self) -> GroupResult<Vec<u8>> {
        let members = member_list_encode(&self.members);
        let (own_iter, own_ck) = self.own_chain.export();
        let peers: Vec<Value> = self
            .peer_chains
            .iter()
            .map(|((acc, dev), chain)| {
                let (ck, iter, skipped) = chain.export();
                Value::map(vec![
                    ("account", Value::bytes(acc.to_vec())),
                    ("device", Value::bytes(dev.to_vec())),
                    ("chain_key", Value::bytes(ck.to_vec())),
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
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("group", Value::bytes(self.group_id.to_vec())),
            ("epoch", Value::Uint(self.epoch)),
            ("creator", Value::bytes(self.creator.to_vec())),
            ("own_account", Value::bytes(self.own_account.to_vec())),
            ("own_device", Value::bytes(self.own_device.to_vec())),
            ("members", members),
            ("own_seed", Value::bytes(self.own_chain.seed.to_vec())),
            ("own_chain_key", Value::bytes(own_ck.to_vec())),
            ("own_iteration", Value::Uint(own_iter)),
            ("peers", Value::Array(peers)),
        ]))?)
    }

    /// エクスポート状態から復元する。
    pub fn import(bytes: &[u8]) -> GroupResult<Self> {
        let err = || {
            GroupError::Core(kamelio_core::error::CoreError::MalformedObject(
                "group session export",
            ))
        };
        let v = kamelio_cbor::decode(bytes)?;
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
        let mut seed = [0u8; 32];
        let sb = v.get_bytes("own_seed").ok_or_else(err)?;
        if sb.len() != 32 {
            return Err(err());
        }
        seed.copy_from_slice(sb);
        let own_ck = b32("own_chain_key")?;
        let own_iter = v.get_uint("own_iteration").ok_or_else(err)?;
        let mut peer_chains = std::collections::HashMap::new();
        for item in v.get("peers").and_then(|x| x.as_array()).ok_or_else(err)? {
            let acc = account_bytes(item, "account")?;
            let dev = device_bytes(item, "device")?;
            let ckb = item.get_bytes("chain_key").ok_or_else(err)?;
            if ckb.len() != 32 {
                return Err(err());
            }
            let mut ck = [0u8; 32];
            ck.copy_from_slice(ckb);
            let iter = item.get_uint("iteration").ok_or_else(err)?;
            let mut skipped = Vec::new();
            if let Some(arr) = item.get("skipped").and_then(|x| x.as_array()) {
                for sk in arr {
                    let i = sk.get_uint("i").ok_or_else(err)?;
                    let sb2 = sk.get_bytes("s").ok_or_else(err)?;
                    if sb2.len() != 32 {
                        return Err(err());
                    }
                    let mut s32 = [0u8; 32];
                    s32.copy_from_slice(sb2);
                    skipped.push((i, s32));
                }
            }
            peer_chains.insert((acc, dev), crate::chain::ReceiverChain::import(ck, iter, skipped));
        }
        Ok(GroupSession {
            group_id: b32("group")?,
            epoch: v.get_uint("epoch").ok_or_else(err)?,
            creator: b32("creator")?,
            own_account: b32("own_account")?,
            own_device: device_bytes(&v, "own_device")?,
            members: member_list_decode(v.get("members").ok_or_else(err)?)?,
            own_chain: crate::chain::SenderChain::import(seed, own_iter, own_ck),
            peer_chains,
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
    fn encrypt_decrypt_roundtrip() {
        let (mut alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let msg = alice_gs
            .encrypt(b"group hello", alice.device().signing_key())
            .unwrap();
        let plaintext = bob_gs.decrypt(&msg).unwrap();
        assert_eq!(plaintext, b"group hello");
    }

    #[test]
    fn out_of_order_group_messages() {
        let (mut alice_gs, mut bob_gs, alice, _bob) = alice_creates_with_bob();
        let sk = alice.device().signing_key();
        let m0 = alice_gs.encrypt(b"m0", sk).unwrap();
        let m1 = alice_gs.encrypt(b"m1", sk).unwrap();
        let m2 = alice_gs.encrypt(b"m2", sk).unwrap();
        // 逆順で受信してもすべて復号できる。
        assert_eq!(bob_gs.decrypt(&m2).unwrap(), b"m2");
        assert_eq!(bob_gs.decrypt(&m0).unwrap(), b"m0");
        assert_eq!(bob_gs.decrypt(&m1).unwrap(), b"m1");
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
    fn triad_accounts_helper_unused_warning_silencer() {
        let _ = accounts();
    }
}
