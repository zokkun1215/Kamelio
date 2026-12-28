//! クライアント状態のスナップショット(§15.7 / §24)。
//!
//! セッション・プレキー・会話状態を含む完全な状態を CBOR に書き出し、
//! Vault(§24.4)に暗号化して保管する。スナップショットは秘密鍵素材を
//! 含むため、平文のまま保存してはならない。
//!
//! ## 永続化規律(重要 — クラッシュ窓のラチェット巻き戻し防止)
//!
//! ラチェットは暗号化のたびに前進する。「送信後・永続化前」にクラッシュ
//! すると、復元された状態は送信済みの暗号文より古いチェーン位置を持ち、
//! メッセージ鍵の再利用(GCM ノンス再使用)につながる。これを防ぐため、
//! アプリケーションは以下の順序を守らなければならない:
//!
//! 1. 暗号化(メモリ内でラチェットが前進する)
//! 2. `export_state` で前進後の状態を捕捉する
//! 3. Vault へ原子的に永続化する
//! 4. その後にネットワークへ送信(フラッシュ)する
//!
//! 不変条件: **永続化が済むまで送信してはならない**。
//! この順序なら、どの時点でクラッシュしてもチェーン位置は送信済み
//! 暗号文より新しいか同じであり、鍵の再利用は起きない。

use crate::client::{Client, ClientError, ClientResult};
use crate::message::ConversationReceiver;
use kamelio_cbor::Value;
use kamelio_core::account::Account;
use kamelio_core::error::CoreError;
use kamelio_core::keys::DeviceKeys;
use kamelio_core::objects::{ModList, SignedPayload};
use kamelio_core::prekey::PrekeySecrets;
use kamelio_core::recovery::{derive_root_seeds, ENTROPY_LEN};
use kamelio_session::Session;
use zeroize::Zeroizing;

fn err() -> CoreError {
    CoreError::MalformedObject("client snapshot")
}

/// スナップショット単体を読み込むときの最大長。Vault のペイロード上限と揃える
/// (旧版が書いた大きな Vault も読めるようにする)。
pub const MAX_SNAPSHOT_LEN: usize = kamelio_core::vault::MAX_PAYLOAD_LEN;

/// エクスポートするクライアントスナップショットの最大長。
/// Vault のペイロード上限から、エンジン側の app_data 予算(8 MiB)と CBOR
/// エンベロープのオーバーヘッドを差し引いて、合成後に必ず Vault へ収まるようにする。
/// (ここで上限を使い切ると app_data と合わせて seal に失敗し、永続化できなくなる。)
pub const MAX_EXPORT_SNAPSHOT_LEN: usize = kamelio_core::vault::MAX_PAYLOAD_LEN
    - 8 * 1024 * 1024
    - 4096;

impl Client {
    /// 状態を CBOR にエクスポートする。
    ///
    /// `entropy` はリカバリーフレーズのエントロピー。ルート鍵の再構成に
    /// 必要なのでスナップショットに含める(Vault で暗号化される前提)。
    ///
    /// モジュールレベルの「永続化規律」参照: 暗号化した送信分は
    /// 必ずこのエクスポートと永続化の完了後にネットワークへ送ること。
    ///
    /// 返り値は秘密鍵素材を含むため、破棄時にゼロ化される `Zeroizing` で返す
    /// (中間の値ツリーも同様にゼロ化する)。
    ///
    /// 出力はエクスポート上限 `MAX_EXPORT_SNAPSHOT_LEN`(Vault のペイロード上限から
    /// app_data とエンベロープの余白を引いた値)以内に収める。超える場合はベストエフォートの記録(会話ごとの重複検出
    /// 記録 seen・先行受信 seq、最後に追い出し済みセッションのリプレイ履歴)を
    /// 古い順に段階的に削る。保留バッファは削らない
    /// (取得済み・ack 済みの暗号文の唯一の保管先であるため)。
    ///
    /// それでも超える場合はエラーにする(読み戻せない Vault を書かないため)。
    /// 鍵・セッション・グループ・ラチェットのスキップ鍵・初期メッセージ履歴は削らない
    /// (削ると未受信の順序逆転分が復号不能になって ack で喪失したり、初期メッセージの
    /// リプレイ履歴喪失でセッション巻き戻しが通りやすくなったりするため)。
    pub fn export_state(&self, entropy: &[u8; ENTROPY_LEN]) -> ClientResult<Zeroizing<Vec<u8>>> {
        self.export_state_with_limit(entropy, MAX_EXPORT_SNAPSHOT_LEN)
    }

    /// エクスポート上限を呼び出し側が指定する版。Vault に実際に入る app_data の
    /// 大きさに応じて余白を使えるよう、永続化側はこちらを使う。上限は
    /// `MAX_SNAPSHOT_LEN` を超えない(旧版が書いた 8 MiB 超のスナップショットも、
    /// app_data が小さければ保存し続けられる)。
    pub fn export_state_with_limit(
        &self,
        entropy: &[u8; ENTROPY_LEN],
        max_len: usize,
    ) -> ClientResult<Zeroizing<Vec<u8>>> {
        let max_len = max_len.min(MAX_SNAPSHOT_LEN);
        // 保留(順序逆転の暗号文)・セッション・スキップ鍵は削らない。アプリは保存後に
        // 取得分をノードで ack するため、ここで捨てるとメッセージが失われる。
        // 削るのはベストエフォートの重複検出記録(seen/ahead)と追い出し済みセッションの
        // リプレイ履歴だけにする。
        for (limit, retired) in [
            (usize::MAX, usize::MAX),
            (1024usize, usize::MAX),
            (256, usize::MAX),
            (32, 4096),
            (0, 4096),
            (0, 0),
        ] {
            let out = self.export_state_degraded(entropy, limit, retired)?;
            if out.len() <= max_len {
                return Ok(out);
            }
        }
        Err(ClientError::Core(CoreError::MalformedObject(
            "client snapshot exceeds size limit",
        )))
    }

    /// 会話ごとの seen/ahead を新しい側 `receiver_limit` 件、追い出したセッションの
    /// 初期メッセージ履歴を新しい側 `retired_limit` 件までに切り詰めてエクスポートする。
    fn export_state_degraded(
        &self,
        entropy: &[u8; ENTROPY_LEN],
        receiver_limit: usize,
        retired_limit: usize,
    ) -> ClientResult<Zeroizing<Vec<u8>>> {
        let pending_value: Vec<Value> = self
            .pending_entries()
            .map(|p| {
                Value::map(vec![
                    ("t", Value::Uint(p.held_at)),
                    ("b", Value::bytes(p.blob.clone())),
                    ("s", Value::Uint(p.speculative as u64)),
                ])
            })
            .collect();
        // 途中でエラーになっても、構築済みのセッション状態(秘密)をゼロ化する。
        let mut sessions: Zeroizing<Vec<Value>> = Zeroizing::new(Vec::new());
        for (peer_key, session) in self.sessions_iter() {
            {
                let exported = session.export()?;
                let mut entries = vec![
                    ("peer_key", Value::bytes(peer_key.to_vec())),
                    ("data", Value::bytes(exported.to_vec())),
                ];
                if let Some(u) = self.session_last_used(peer_key) {
                    entries.push(("last_used", Value::Uint(u)));
                }
                if let Some(acc) = self.session_account(peer_key) {
                    entries.push(("account", Value::bytes(acc.to_vec())));
                }
                let initials = self.session_initials_of(peer_key);
                if !initials.is_empty() {
                    entries.push((
                        "initials",
                        Value::Array(initials.iter().map(|h| Value::bytes(h.to_vec())).collect()),
                    ));
                }
                if let Some(vk) = self.session_peer_vk(peer_key) {
                    entries.push(("peer_vk", Value::bytes(vk)));
                }
                sessions.push(Value::map(entries));
            }
        }
        // 順序逆転で保留中の暗号文(E2EE のまま)。永続化しておけば
        // アプリケーションは取得分をすべてノードで受領確認できる。
        let pending = pending_value;
        let send_seqs: Vec<Value> = self
            .send_seqs_iter()
            .map(|(conv, seq)| {
                Value::map(vec![
                    ("conv", Value::bytes(conv.to_vec())),
                    ("seq", Value::Uint(*seq)),
                ])
            })
            .collect();
        let receivers: Vec<Value> = self
            .receivers_iter()
            .map(|(conv, rx)| {
                let (next_seq, mut seen, mut ahead) = rx.export();
                // 縮退時は古い側を削る(seen は古い順。ahead は小さい seq を残す)。
                if seen.len() > receiver_limit {
                    seen.drain(..seen.len() - receiver_limit);
                }
                if ahead.len() > receiver_limit {
                    ahead.sort_unstable();
                    ahead.truncate(receiver_limit);
                }
                Value::map(vec![
                    ("conv", Value::bytes(conv.to_vec())),
                    ("next_seq", Value::Uint(next_seq)),
                    (
                        "seen",
                        Value::Array(seen.iter().map(|m| Value::bytes(m.to_vec())).collect()),
                    ),
                    (
                        "ahead",
                        Value::Array(ahead.iter().map(|s| Value::Uint(*s)).collect()),
                    ),
                ])
            })
            .collect();

        let mut groups: Zeroizing<Vec<Value>> = Zeroizing::new(Vec::new());
        for (id, gs) in self.groups.iter() {
            let exported = gs.export().map_err(|_| err())?;
            groups.push(Value::map(vec![
                ("id", Value::bytes(id.to_vec())),
                ("data", Value::bytes(exported.to_vec())),
            ]));
        }
        let tombstones: Vec<Value> = self
            .group_tombstone_order
            .iter()
            .filter_map(|gid| {
                let (creator, epoch) = self.group_tombstones.get(gid)?;
                Some(Value::map(vec![
                    ("id", Value::bytes(gid.to_vec())),
                    ("creator", Value::bytes(creator.to_vec())),
                    ("epoch", Value::Uint(*epoch)),
                ]))
            })
            .collect();
        let left_tombstones: Vec<Value> = self
            .left_group_tombstone_order
            .iter()
            .filter_map(|gid| {
                let (creator, epoch) = self.left_group_tombstones.get(gid)?;
                Some(Value::map(vec![
                    ("id", Value::bytes(gid.to_vec())),
                    ("creator", Value::bytes(creator.to_vec())),
                    ("epoch", Value::Uint(*epoch)),
                ]))
            })
            .collect();
        let v = Zeroizing::new(Value::map(vec![
            ("v", Value::Uint(1)),
            ("entropy", Value::bytes(entropy.to_vec())),
            ("created_at", Value::Uint(self.account().created_at())),
            (
                "device_keys",
                Value::bytes(
                    kamelio_cbor::encode_secret(&*self.account().device().to_secret_cbor()?)?
                        .to_vec(),
                ),
            ),
            ("spk_id", Value::Uint(self.spk_id() as u64)),
            ("pqspk_id", Value::Uint(self.pqspk_id() as u64)),
            (
                "prekeys",
                Value::bytes(
                    kamelio_cbor::encode_secret(&*self.prekeys().to_secret_cbor()?)?.to_vec(),
                ),
            ),
            ("sessions", Value::Array(std::mem::take(&mut *sessions))),
            ("pending", Value::Array(pending)),
            ("use_clock", Value::Uint(self.use_clock())),
            ("group_tombstones", Value::Array(tombstones)),
            ("left_group_tombstones", Value::Array(left_tombstones)),
            ("profile_version", Value::Uint(self.profile_version())),

            (
                "retired_initials",
                Value::Array({
                    let total = self.retired_initials_iter().count();
                    self.retired_initials_iter()
                        .skip(total.saturating_sub(retired_limit))
                        .map(|h| Value::bytes(h.to_vec()))
                        .collect()
                }),
            ),
            ("send_seqs", Value::Array(send_seqs)),
            ("receivers", Value::Array(receivers)),
            ("feed_seq", Value::Uint(self.feed_publisher().export().0)),
            ("feed_hash", Value::bytes(self.feed_publisher().export().1.to_vec())),
            (
                "own_mod_list",
                Value::bytes(kamelio_cbor::encode(&self.own_mod_list().encode_body()?)?),
            ),
            (
                "groups",
                Value::Array(std::mem::take(&mut *groups)),
            ),
            (
                "unassociated_groups",
                Value::Array(
                    self.unassociated_groups
                        .iter()
                        .map(|(id, tag)| {
                            Value::map(vec![
                                ("id", Value::bytes(id.to_vec())),
                                ("tag", Value::bytes(tag.to_vec())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "follows",
                Value::Array(
                    self.follows()
                        .accounts
                        .iter()
                        .map(|a| Value::bytes(a.to_vec()))
                        .collect(),
                ),
            ),
            (
                "version_gate",
                Value::Array(
                    self.version_gate()
                        .entries()
                        .iter()
                        .map(|(kind, key, ver, h)| {
                            Value::map(vec![
                                ("kind", Value::Uint(*kind)),
                                ("key", Value::bytes(key.clone())),
                                ("version", Value::Uint(*ver)),
                                ("hash", Value::bytes(h.to_vec())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]));
        Ok(kamelio_cbor::encode_secret(&v)?)
    }

    /// スナップショットからクライアントを復元する。
    /// 返り値は `(Client, ルート鍵検証用の次期ルート鍵)`。
    pub fn import_state(bytes: &[u8]) -> ClientResult<(Client, kamelio_core::hybrid::HybridSigningKey)> {
        // 値ツリーは秘密鍵素材を含むため、破棄時にゼロ化する。
        // スナップショットは Vault の上限まで大きくなりうるので、CBOR の既定上限
        // (4 MiB)ではなくスナップショット上限で読む(書けたものは必ず読める)。
        // decode_secret_with_limits は先に Zeroizing で包んでから末尾バイトを検査するため、
        // TrailingBytes で失敗した場合も秘密を含む値ツリーがゼロ化される。
        let v = kamelio_cbor::decode_secret_with_limits(
            bytes,
            MAX_SNAPSHOT_LEN,
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        if v.get_uint("v") != Some(1) {
            return Err(ClientError::Core(err()));
        }
        let entropy_bytes = v.get_bytes("entropy").ok_or_else(|| ClientError::Core(err()))?;
        if entropy_bytes.len() != ENTROPY_LEN {
            return Err(ClientError::Core(err()));
        }
        let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
        entropy.copy_from_slice(entropy_bytes);
        let seeds = derive_root_seeds(&entropy)?;

        let device_cbor = v
            .get_bytes("device_keys")
            .ok_or_else(|| ClientError::Core(err()))?;
        let device_value = kamelio_cbor::decode_secret_with_limits(
            device_cbor,
            device_cbor.len().max(1024),
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        let device = DeviceKeys::from_secret_cbor(&device_value)?;
        let created_at = v.get_uint("created_at").ok_or_else(|| ClientError::Core(err()))?;
        let (account, next_root) = Account::from_parts(&seeds, device, created_at)?;

        let prekeys_cbor = v.get_bytes("prekeys").ok_or_else(|| ClientError::Core(err()))?;
        let prekeys_value = kamelio_cbor::decode_secret_with_limits(
            prekeys_cbor,
            prekeys_cbor.len().max(1024),
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        let prekeys = PrekeySecrets::from_secret_cbor(&prekeys_value)?;

        let id32 = |key: &str| -> ClientResult<u32> {
            let x = v.get_uint(key).ok_or_else(|| ClientError::Core(err()))?;
            u32::try_from(x).map_err(|_| ClientError::Core(err()))
        };
        let mut client = Client::from_parts(account, prekeys, id32("spk_id")?, id32("pqspk_id")?);

        // フィード連鎖状態(§19.2)。古いスナップショットには無いので任意。
        if let (Some(seq), Some(hash)) = (v.get_uint("feed_seq"), v.get_bytes("feed_hash")) {
            if hash.len() == 32 {
                let mut h = [0u8; 32];
                h.copy_from_slice(hash);
                client.restore_feed(seq, h);
            }
        }

        // 自分のモデレーションリスト。任意フィールド(旧スナップショットには無い)。
        // 値自体は公開操作の記録で秘密ではないが、版と累積 add/del は送信前状態の
        // 唯一の保管先なので永続化する。
        if let Some(bytes) = v.get_bytes("own_mod_list") {
            let mv = kamelio_cbor::decode_secret_with_limits(
                bytes,
                bytes.len().max(1024),
                kamelio_cbor::DEFAULT_MAX_DEPTH,
            )?;
            let list = <ModList as SignedPayload>::decode_body(&mv)?;
            client.restore_own_mod_list(list);
        }

        // セッション。
        for item in v
            .get("sessions")
            .and_then(|x| x.as_array())
            .ok_or_else(|| ClientError::Core(err()))?
        {
            let pk = item.get_bytes("peer_key").ok_or_else(|| ClientError::Core(err()))?;
            if pk.len() != 32 {
                return Err(ClientError::Core(err()));
            }
            let mut peer_key = [0u8; 32];
            peer_key.copy_from_slice(pk);
            let data = item.get_bytes("data").ok_or_else(|| ClientError::Core(err()))?;
            let session = Session::import(data)?;
            client.insert_session(peer_key, session);
            if let Some(u) = item.get_uint("last_used") {
                client.restore_session_last_used(peer_key, u);
            }
            // リプレイ検査用の初期メッセージハッシュ履歴(旧形式は最新 1 件の "initial")。
            let mut initials: Vec<&[u8]> = Vec::new();
            if let Some(ih) = item.get_bytes("initial") {
                initials.push(ih);
            }
            if let Some(arr) = item.get("initials").and_then(|x| x.as_array()) {
                if arr.len() > Client::MAX_INITIALS_PER_PEER {
                    return Err(ClientError::Core(err()));
                }
                for h in arr {
                    initials.push(h.as_bytes().ok_or_else(|| ClientError::Core(err()))?);
                }
            }
            for ih in initials {
                if ih.len() != 32 {
                    return Err(ClientError::Core(err()));
                }
                let mut h = [0u8; 32];
                h.copy_from_slice(ih);
                client.record_session_initial(peer_key, h);
            }
            // セッション相手の検証鍵(身分束縛)。
            if let Some(vk) = item.get_bytes("peer_vk") {
                client.insert_session_vk(peer_key, vk.to_vec());
            }
            if let Some(acc) = item.get_bytes("account") {
                if acc.len() == 32 {
                    let mut a = [0u8; 32];
                    a.copy_from_slice(acc);
                    client.associate_session_account(peer_key, a);
                }
            }
        }

        if let Some(c) = v.get_uint("use_clock") {
            client.restore_use_clock(c);
        }
        if let Some(arr) = v.get("group_tombstones").and_then(|x| x.as_array()) {
            if arr.len() > Client::MAX_GROUP_TOMBSTONES {
                return Err(ClientError::Core(err()));
            }
            for item in arr {
                let id = item.get_bytes("id").ok_or_else(|| ClientError::Core(err()))?;
                let cr = item.get_bytes("creator").ok_or_else(|| ClientError::Core(err()))?;
                let ep = item.get_uint("epoch").ok_or_else(|| ClientError::Core(err()))?;
                if id.len() != 32 || cr.len() != 32 {
                    return Err(ClientError::Core(err()));
                }
                let mut gid = [0u8; 32];
                gid.copy_from_slice(id);
                let mut creator = [0u8; 32];
                creator.copy_from_slice(cr);
                client.add_group_tombstone(gid, creator, ep);
            }
        }
        if let Some(arr) = v.get("left_group_tombstones").and_then(|x| x.as_array()) {
            if arr.len() > Client::MAX_GROUP_TOMBSTONES {
                return Err(ClientError::Core(err()));
            }
            for item in arr {
                let id = item.get_bytes("id").ok_or_else(|| ClientError::Core(err()))?;
                let cr = item.get_bytes("creator").ok_or_else(|| ClientError::Core(err()))?;
                let ep = item.get_uint("epoch").ok_or_else(|| ClientError::Core(err()))?;
                if id.len() != 32 || cr.len() != 32 {
                    return Err(ClientError::Core(err()));
                }
                let mut gid = [0u8; 32];
                gid.copy_from_slice(id);
                let mut creator = [0u8; 32];
                creator.copy_from_slice(cr);
                client.add_left_group_tombstone(gid, creator, ep);
            }
        }
        if let Some(pv) = v.get_uint("profile_version") {
            client.restore_profile_version(pv);
        }
        if let Some(arr) = v.get("retired_initials").and_then(|x| x.as_array()) {
            if arr.len() > Client::MAX_RETIRED_INITIALS {
                return Err(ClientError::Core(err()));
            }
            for item in arr {
                let b = item.as_bytes().ok_or_else(|| ClientError::Core(err()))?;
                if b.len() != 32 {
                    return Err(ClientError::Core(err()));
                }
                let mut h = [0u8; 32];
                h.copy_from_slice(b);
                client.retire_initial(h);
            }
        }

        // 保留中の暗号文(旧形式には無いので任意)。上限は push_pending が守る。
        if let Some(arr) = v.get("pending").and_then(|x| x.as_array()) {
            if arr.len() > Client::MAX_PENDING {
                return Err(ClientError::Core(err()));
            }
            for item in arr {
                // 新形式は {t: 保持時刻, b: blob}。旧形式は blob のみ(時刻は未記録 = 0)。
                let (t, blob, stored_speculative) = match item {
                    Value::Bytes(b) => (0, b.as_slice(), None),
                    _ => (
                        item.get_uint("t").ok_or_else(|| ClientError::Core(err()))?,
                        item.get_bytes("b").ok_or_else(|| ClientError::Core(err()))?,
                        item.get_uint("s").map(|s| s != 0),
                    ),
                };
                // 旧形式(分類なし)は既知チェーン判定で再分類する。
                let speculative = stored_speculative
                    .unwrap_or_else(|| client.is_speculative_pending(blob));
                client.restore_pending(t, blob, speculative)?;
            }
        }


        // 送信シーケンス。
        for item in v
            .get("send_seqs")
            .and_then(|x| x.as_array())
            .ok_or_else(|| ClientError::Core(err()))?
        {
            let conv = item.get_bytes("conv").ok_or_else(|| ClientError::Core(err()))?;
            if conv.len() != 32 {
                return Err(ClientError::Core(err()));
            }
            let mut c = [0u8; 32];
            c.copy_from_slice(conv);
            let seq = item.get_uint("seq").ok_or_else(|| ClientError::Core(err()))?;
            client.insert_send_seq(c, seq);
        }

        // 受信状態。
        for item in v
            .get("receivers")
            .and_then(|x| x.as_array())
            .ok_or_else(|| ClientError::Core(err()))?
        {
            let conv = item.get_bytes("conv").ok_or_else(|| ClientError::Core(err()))?;
            if conv.len() != 32 {
                return Err(ClientError::Core(err()));
            }
            let mut c = [0u8; 32];
            c.copy_from_slice(conv);
            let next_seq = item.get_uint("next_seq").ok_or_else(|| ClientError::Core(err()))?;
            let seen: Vec<[u8; 32]> = item
                .get("seen")
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|m| {
                            m.as_bytes().and_then(|b| {
                                if b.len() == 32 {
                                    let mut out = [0u8; 32];
                                    out.copy_from_slice(b);
                                    Some(out)
                                } else {
                                    None
                                }
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let ahead: Vec<u64> = item
                .get("ahead")
                .and_then(|x| x.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_uint()).collect())
                .unwrap_or_default();
            client.insert_receiver(c, ConversationReceiver::import(next_seq, seen, ahead));
        }

        // グループ状態(§20, ADR 0004)。古いスナップショットには無いので任意。
        if let Some(arr) = v.get("groups").and_then(|x| x.as_array()) {
            for item in arr {
                let id_b = item.get_bytes("id").ok_or_else(|| ClientError::Core(err()))?;
                if id_b.len() != 32 {
                    return Err(ClientError::Core(err()));
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(id_b);
                let data = item.get_bytes("data").ok_or_else(|| ClientError::Core(err()))?;
                // 1 グループの不正(旧版で保存された不正な名簿など)で Vault 全体を
                // 開けなくしない。読めないグループだけを捨てる(鍵・セッションは保持)。
                // グループ数の上限は招待による参加にだけ適用する。自分で作成した
                // グループを含め、保存されたものはすべて読み込む(黙って捨てない)。
                if let Ok(gs) = kamelio_group::GroupSession::import(data) {
                    client.groups.insert(id, gs);
                }
            }
        }
        if let Some(arr) = v.get("unassociated_groups").and_then(|x| x.as_array()) {
            for item in arr.iter().take(Client::MAX_UNASSOCIATED_GROUPS) {
                let Some(id_b) = item.get_bytes("id") else {
                    continue;
                };
                let Some(tag_b) = item.get_bytes("tag") else {
                    continue;
                };
                if id_b.len() == 32 && tag_b.len() == 32 {
                    let mut id = [0u8; 32];
                    id.copy_from_slice(id_b);
                    if client.groups.contains_key(&id) {
                        let mut tag = [0u8; 32];
                        tag.copy_from_slice(tag_b);
                        client.unassociated_groups.insert(id, tag);
                    }
                }
            }
        }

        // フォロー関係。任意フィールド。
        if let Some(arr) = v.get("follows").and_then(|x| x.as_array()) {
            for item in arr {
                if let Some(b) = item.as_bytes() {
                    if b.len() == 32 {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(b);
                        client.follows_mut().follow(a);
                    }
                }
            }
        }
        // 巻き戻しゲート(§17)。任意フィールド。旧形式(follow_accepted)
        // はアカウント単位で kind 区別がなかったため移行せず破棄する
        // (初回フェッチで TOFU により再学習される)。
        if let Some(arr) = v.get("version_gate").and_then(|x| x.as_array()) {
            let mut entries = Vec::with_capacity(arr.len().min(crate::social::VersionGate::MAX_ENTRIES));
            for item in arr.iter().take(crate::social::VersionGate::MAX_ENTRIES) {
                let kind = item.get_uint("kind");
                let key = item.get_bytes("key");
                let ver = item.get_uint("version");
                let hash = item.get_bytes("hash");
                if let (Some(kind), Some(key), Some(ver), Some(hash)) = (kind, key, ver, hash) {
                    if hash.len() == 32 && key.len() <= crate::social::VersionGate::MAX_KEY_LEN {
                        let mut h = [0u8; 32];
                        h.copy_from_slice(hash);
                        entries.push((kind, key.to_vec(), ver, h));
                    }
                }
            }
            client.version_gate_mut().restore(entries);
        }

        Ok((client, next_root))
    }
}

#[cfg(test)]
mod tests {
    use crate::client::PeerDevice;
    use crate::client::Client;
    use kamelio_core::account::Account;
    
    fn make_client() -> (Client, zeroize::Zeroizing<[u8; 32]>) {
        // テスト用にエントロピーを固定してアカウントを作る。
        let entropy = zeroize::Zeroizing::new([9u8; 32]);
        let seeds = kamelio_core::recovery::derive_root_seeds(&entropy).unwrap();
        let device = kamelio_core::keys::DeviceKeys::generate(1000);
        let account = Account::from_parts(&seeds, device, 1000).unwrap().0;
        (Client::new(account, 5, 5), entropy)
    }

    #[test]
    fn snapshot_continues_conversation() {
        let (mut alice, alice_entropy) = make_client();
        let (mut bob, _) = make_client();

        let bob_peer = PeerDevice {
            account: bob.account().account_id(),
            device_id: bob.account().device().device_id(),
            ikx_public: bob.account().device().ikx_secret().public_key(),
            bundle: bob.issue_bundle(1, 1000, 99999).unwrap(),
        };

        // 会話を開始。
        let b1 = alice.send_text(&bob_peer, "before snapshot", 1500).unwrap();
        bob.receive(&b1, 1500).unwrap();

        // alice をスナップショット→ Vault 相当の往復 → 復元。
        let snapshot = alice.export_state(&alice_entropy).unwrap();
        let (mut alice2, _next_root) = Client::import_state(&snapshot).unwrap();

        // 復元後も同じセッションで送信できる。
        let b2 = alice2.send_text(&bob_peer, "after restore", 1501).unwrap();
        let events = bob.receive(&b2, 1501).unwrap();
        assert_eq!(events[0].message.content.body, "after restore");

        // seq は連続している(1 から。0 は before snapshot)。
        assert_eq!(events[0].message.content.seq, 1);
    }

    #[test]
    fn snapshot_in_vault() {
        let (alice, entropy) = make_client();
        let snapshot = alice.export_state(&entropy).unwrap();

        // Vault で暗号化して保管(§24.4)。
        let vault_bytes = kamelio_core::vault::Vault::seal(b"test-password", &snapshot).unwrap();
        let opened = kamelio_core::vault::Vault::open(b"test-password", &vault_bytes).unwrap();
        let (restored, _) = Client::import_state(&opened).unwrap();

        // 復元されたクライアントは同じアカウント ID を持つ。
        assert_eq!(
            restored.account().account_id(),
            alice.account().account_id()
        );
        // バンドルも再発行できる(プレキーが復元されている)。
        assert!(restored.issue_bundle(1, 1000, 99999).is_ok());
    }

    #[test]
    fn wrong_password_blocks_restore() {
        let (alice, entropy) = make_client();
        let snapshot = alice.export_state(&entropy).unwrap();
        let vault_bytes = kamelio_core::vault::Vault::seal(b"correct", &snapshot).unwrap();
        // パスワードを忘れたら復元できない(§24.4)。
        assert!(kamelio_core::vault::Vault::open(b"wrong", &vault_bytes).is_err());
    }
}

#[cfg(test)]
mod degradation_tests {
    use super::*;
    use crate::client::PeerDevice;

    #[test]
    fn export_state_never_trims_skipped_sessions_or_initial_history() {
        // 必須状態(セッション・スキップ鍵・初期メッセージ履歴・account/peer_vk 束縛)は
        // 削らない。スキップ鍵が残っていれば、復元後も順序逆転で届いた古い分を復号できる。
        let na = Account::create(1000).unwrap();
        let entropy = na.recovery_phrase.to_entropy().unwrap();
        let mut alice = Client::new(Account::create(1000).unwrap().account, 5, 5);
        let mut bob = Client::new(na.account, 5, 5);
        let bundle = bob.issue_bundle(1, 1000, 99999).unwrap();
        let b_peer = PeerDevice {
            account: bob.account().account_id(),
            device_id: bob.account().device().device_id(),
            ikx_public: bob.account().device().ikx_secret().public_key(),
            bundle,
        };
        let first = alice.send_text(&b_peer, "init", 1000).unwrap();
        bob.receive(&first, 1000).unwrap();
        // 512 件飛ばしを 4 回行うと 2048 件のスキップ鍵ができる。
        // 飛ばした各回の先頭(i=10)を後から届ける。
        let mut delayed = Vec::new();
        for round in 0..4u32 {
            let mut last = Vec::new();
            for i in 0..=512u32 {
                let m = alice.send_text(&b_peer, &format!("s{round}-{i}"), 1001).unwrap();
                if i == 10 {
                    delayed.push(m.clone());
                }
                if i == 512 {
                    last = m;
                }
            }
            bob.receive(&last, 1001).unwrap();
        }

        let snap = bob.export_state(&entropy).expect("export within budget");
        assert!(snap.len() <= MAX_EXPORT_SNAPSHOT_LEN);
        let (mut restored, _) = Client::import_state(&snap).expect("roundtrip");
        assert_eq!(restored.session_count(), bob.session_count());
        // 復元したクライアントが遅延分をすべて復号できる(スキップ鍵が削られていない)。
        for m in &delayed {
            let evs = restored.receive(m, 1002).expect("delayed message must decrypt");
            assert_eq!(evs.len(), 1);
        }

        // セッションの束縛(account / peer_vk / initials)も保たれること。
        let restored_keys: Vec<[u8; 32]> = restored.sessions_iter().map(|(k, _)| *k).collect();
        for pk in restored_keys {
            assert_eq!(
                restored.session_peer_account(&pk),
                bob.session_peer_account(&pk)
            );
            assert_eq!(restored.session_peer_vk(&pk), bob.session_peer_vk(&pk));
            assert_eq!(restored.session_initials_of(&pk), bob.session_initials_of(&pk));
        }

        // 巨大な必須状態(セッションの skipped 合計が上限超過)は削らずに Err を返す。
        let mut big = Client::new(Account::create(1000).unwrap().account, 5, 5);
        let template = bob.sessions_iter().next().unwrap().1.export().unwrap();
        for i in 0..700usize {
            let mut pk2 = [0u8; 32];
            pk2[..2].copy_from_slice(&(i as u16).to_be_bytes());
            pk2[2] = 0xAA;
            big.insert_session_for_test(
                pk2,
                Session::import(&template).unwrap(),
                (i as u64) + 1,
            );
        }
        assert!(
            big.export_state(&entropy).is_err(),
            "must fail rather than drop sessions/skipped"
        );

        // 旧版が許容した 8 MiB 超(16 MiB 未満)のスナップショットも、app_data 分の
        // 余白がある限り動的上限付きで保存できる。
        let empty = Client::new(Account::create(1000).unwrap().account, 1, 1)
            .export_state_with_limit(&entropy, MAX_SNAPSHOT_LEN)
            .unwrap();
        let mut one = Client::new(Account::create(1000).unwrap().account, 1, 1);
        let mut pk1 = [0u8; 32];
        pk1[0] = 0x7e;
        one.insert_session_for_test(pk1, Session::import(&template).unwrap(), 1);
        let one_len = one
            .export_state_with_limit(&entropy, MAX_SNAPSHOT_LEN)
            .unwrap()
            .len();
        let per = one_len.saturating_sub(empty.len());
        assert!(per > 0);
        let target = MAX_EXPORT_SNAPSHOT_LEN + 256 * 1024;
        let count = ((target.saturating_sub(empty.len())) / per).max(1);
        let mut mid = Client::new(Account::create(1000).unwrap().account, 1, 1);
        for i in 0..count {
            let mut pk = [0u8; 32];
            pk[..4].copy_from_slice(&(i as u32).to_be_bytes());
            pk[31] = 0xAD;
            mid.insert_session_for_test(pk, Session::import(&template).unwrap(), (i as u64) + 1);
        }
        assert!(
            mid.export_state(&entropy).is_err(),
            "fixed 8 MiB budget rejects a legacy 8-16 MiB snapshot"
        );
        let snap = mid
            .export_state_with_limit(&entropy, MAX_SNAPSHOT_LEN.saturating_sub(4096))
            .expect("dynamic budget must preserve a legacy 8-16 MiB snapshot");
        assert!(snap.len() > MAX_EXPORT_SNAPSHOT_LEN);
        assert!(snap.len() <= MAX_SNAPSHOT_LEN);
    }
}
