//! クライアント状態のスナップショット(§15.7 / §24)。
//!
//! セッション・プレキー・会話状態を含む完全な状態を CBOR に書き出し、
//! Vault(§24.4)に暗号化して保管する。スナップショットは秘密鍵素材を
//! 含むため、平文のまま保存してはならない。

use crate::client::{Client, ClientError, ClientResult};
use crate::message::ConversationReceiver;
use kamelio_cbor::Value;
use kamelio_core::account::Account;
use kamelio_core::error::CoreError;
use kamelio_core::keys::DeviceKeys;
use kamelio_core::prekey::PrekeySecrets;
use kamelio_core::recovery::{derive_root_seeds, ENTROPY_LEN};
use kamelio_session::Session;
use zeroize::Zeroizing;

fn err() -> CoreError {
    CoreError::MalformedObject("client snapshot")
}

impl Client {
    /// 状態を CBOR にエクスポートする。
    ///
    /// `entropy` はリカバリーフレーズのエントロピー。ルート鍵の再構成に
    /// 必要なのでスナップショットに含める(Vault で暗号化される前提)。
    pub fn export_state(&self, entropy: &[u8; ENTROPY_LEN]) -> ClientResult<Vec<u8>> {
        let sessions: Vec<Value> = self
            .sessions_iter()
            .map(|(peer_key, session)| {
                let mut entries = vec![
                    ("peer_key", Value::bytes(peer_key.to_vec())),
                    ("data", Value::bytes(session.export()?)),
                ];
                if let Some(acc) = self.session_account(peer_key) {
                    entries.push(("account", Value::bytes(acc.to_vec())));
                }
                Ok(Value::map(entries))
            })
            .collect::<ClientResult<Vec<_>>>()?;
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
                let (next_seq, seen, ahead) = rx.export();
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

        let v = Value::map(vec![
            ("v", Value::Uint(1)),
            ("entropy", Value::bytes(entropy.to_vec())),
            ("created_at", Value::Uint(self.account().created_at())),
            (
                "device_keys",
                Value::bytes(kamelio_cbor::encode(&self.account().device().to_secret_cbor())?),
            ),
            ("spk_id", Value::Uint(self.spk_id() as u64)),
            ("pqspk_id", Value::Uint(self.pqspk_id() as u64)),
            (
                "prekeys",
                Value::bytes(kamelio_cbor::encode(&self.prekeys().to_secret_cbor()?)?),
            ),
            ("sessions", Value::Array(sessions)),
            ("send_seqs", Value::Array(send_seqs)),
            ("receivers", Value::Array(receivers)),
            ("feed_seq", Value::Uint(self.feed_publisher().export().0)),
            ("feed_hash", Value::bytes(self.feed_publisher().export().1.to_vec())),
            (
                "groups",
                Value::Array(
                    self.groups
                        .iter()
                        .map(|(id, gs)| {
                            Ok(Value::map(vec![
                                ("id", Value::bytes(id.to_vec())),
                                ("data", Value::bytes(gs.export().map_err(|_| err())?)),
                            ]))
                        })
                        .collect::<ClientResult<Vec<_>>>()?,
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
                "follow_accepted",
                Value::Array(
                    self.follows()
                        .accepted
                        .iter()
                        .map(|(a, ver, h)| {
                            Value::map(vec![
                                ("account", Value::bytes(a.to_vec())),
                                ("version", Value::Uint(*ver)),
                                ("hash", Value::bytes(h.to_vec())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]);
        Ok(kamelio_cbor::encode(&v)?)
    }

    /// スナップショットからクライアントを復元する。
    /// 返り値は `(Client, ルート鍵検証用の次期ルート鍵)`。
    pub fn import_state(bytes: &[u8]) -> ClientResult<(Client, kamelio_core::hybrid::HybridSigningKey)> {
        let v = kamelio_cbor::decode(bytes)?;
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
        let device_value = kamelio_cbor::decode(device_cbor)?;
        let device = DeviceKeys::from_secret_cbor(&device_value)?;
        let created_at = v.get_uint("created_at").ok_or_else(|| ClientError::Core(err()))?;
        let (account, next_root) = Account::from_parts(&seeds, device, created_at)?;

        let prekeys_cbor = v.get_bytes("prekeys").ok_or_else(|| ClientError::Core(err()))?;
        let prekeys_value = kamelio_cbor::decode(prekeys_cbor)?;
        let prekeys = PrekeySecrets::from_secret_cbor(&prekeys_value)?;

        let mut client = Client::from_parts(
            account,
            prekeys,
            v.get_uint("spk_id").ok_or_else(|| ClientError::Core(err()))? as u32,
            v.get_uint("pqspk_id").ok_or_else(|| ClientError::Core(err()))? as u32,
        );

        // フィード連鎖状態(§19.2)。古いスナップショットには無いので任意。
        if let (Some(seq), Some(hash)) = (v.get_uint("feed_seq"), v.get_bytes("feed_hash")) {
            if hash.len() == 32 {
                let mut h = [0u8; 32];
                h.copy_from_slice(hash);
                client.restore_feed(seq, h);
            }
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
            if let Some(acc) = item.get_bytes("account") {
                if acc.len() == 32 {
                    let mut a = [0u8; 32];
                    a.copy_from_slice(acc);
                    client.associate_session_account(peer_key, a);
                }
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
                let gs = kamelio_group::GroupSession::import(data)
                    .map_err(|_| ClientError::Core(err()))?;
                client.groups.insert(id, gs);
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
        if let Some(arr) = v.get("follow_accepted").and_then(|x| x.as_array()) {
            for item in arr {
                let acc = item.get_bytes("account");
                let ver = item.get_uint("version");
                let hash = item.get_bytes("hash");
                if let (Some(acc), Some(ver), Some(hash)) = (acc, ver, hash) {
                    if acc.len() == 32 && hash.len() == 32 {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(acc);
                        let mut h = [0u8; 32];
                        h.copy_from_slice(hash);
                        client.follows_mut().accepted.push((a, ver, h));
                    }
                }
            }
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
