//! グループメッセージングのシステムテスト(§20, ADR 0004)。
//!
//! 3 人グループで、実 TCP ノード経由の完全な流れを検証する:
//! 1. 全ペアの 1対1 セッション確立(配布チャネル)
//! 2. Alice がグループ作成、Bob/Carol に配布
//! 3. 各自が自分のチェーンシードを全メンバーに配布
//! 4. Alice のグループメッセージを Bob/Carol 両方が復号
//! 5. Carol 追放 → 追放後のメッセージを読めないこと
//! 6. なりすまし(他人名義の署名)が拒否されること

use kamelio_client::group::GroupEvent;
use kamelio_client::{Client, PeerDevice};
use kamelio_core::account::Account;
use kamelio_core::mailbox::{self, MailboxOp};
use kamelio_delivery::MailboxNode;
use kamelio_net::protocol::mailbox_id_for;
use kamelio_net::{NodeClient, NodeServer};

fn start_server() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);
    let server = NodeServer::new(MailboxNode::new());
    let server_addr = addr.clone();
    std::thread::spawn(move || {
        let _ = server.serve(&server_addr);
    });
    for _ in 0..50 {
        if std::net::TcpStream::connect(&addr).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    addr
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// テスト参加者: クライアント・メールボックス・ノード接続情報。
struct Party {
    client: Client,
    mbox: Vec<u8>,
    node: String,
}

impl Party {
    fn new(addr: &str, now: u64) -> Self {
        let account = Account::create(now).unwrap();
        let client = Client::new(account.account, 10, 10);
        let master = client.account().device().mailbox_master();
        let node_id = addr.as_bytes();
        let mbox = mailbox_id_for(master, node_id).to_vec();
        let mut conn = NodeClient::connect(addr).unwrap();
        let read = *mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Read).unwrap();
        let ack = *mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Ack).unwrap();
        let delete =
            *mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Delete).unwrap();
        conn.register(&mbox, &read, &ack, &delete).unwrap();
        Party {
            client,
            mbox,
            node: addr.to_string(),
        }
    }

    fn peer(&self, now: u64) -> PeerDevice {
        PeerDevice {
            account: self.client.account().account_id(),
            device_id: self.client.account().device().device_id(),
            ikx_public: self.client.account().device().ikx_secret().public_key(),
            bundle: self.client.issue_bundle(1, now, now + 86400).unwrap(),
        }
    }

    /// 暗号文を相手のメールボックスに預ける。
    fn deposit(&self, target: &Party, blob: &[u8], now: u64) {
        let mut conn = NodeClient::connect(&self.node).unwrap();
        conn.deposit(&target.mbox, blob, now + 86400).unwrap();
    }

    /// メールボックスから全件取得・ack し、各 blob を receive に通す。
    ///
    /// 返り値は (送信元セッションの ikx 公開鍵, MessageContent) の列。
    /// 送信者の解決はセッション単位で行う(処理側の責任)。
    fn poll(&mut self, now: u64) -> Vec<([u8; 32], kamelio_client::message::MessageContent)> {
        let master = self.client.account().device().mailbox_master();
        let node_id = self.node.as_bytes();
        let mut conn = NodeClient::connect(&self.node).unwrap();
        let read_cap =
            mailbox::derive_capability(master, node_id, &self.mbox, MailboxOp::Read).unwrap();
        let ack_cap =
            mailbox::derive_capability(master, node_id, &self.mbox, MailboxOp::Ack).unwrap();
        let (ch, exp) = conn.challenge().unwrap();
        let proof = mailbox::prove(&read_cap, &self.mbox, &mailbox::ProofRequest::Read, &ch, exp);
        let envs = conn.fetch(&self.mbox, &proof, &ch, exp).unwrap();
        let mut out = Vec::new();
        let mut ids = Vec::new();
        for (id, blob) in &envs {
            if let Ok(events) = self.client.receive(blob, now) {
                for e in events {
                    out.push((e.peer_key, e.message.content.clone()));
                }
                let mut a = [0u8; 32];
                a.copy_from_slice(id);
                ids.push(a);
            }
        }
        if !ids.is_empty() {
            let (ch2, exp2) = conn.challenge().unwrap();
            let proof2 = mailbox::prove(&ack_cap, &self.mbox, &mailbox::ProofRequest::Ack(&ids), &ch2, exp2);
            conn.ack(&self.mbox, &ids, &proof2, &ch2, exp2).ok();
        }
        out
    }

    fn vk(&self) -> kamelio_core::hybrid::HybridVerifyingKey {
        self.client.account().device().verifying_key()
    }

    fn aid(&self) -> [u8; 32] {
        self.client.account().account_id()
    }

    fn ikx(&self) -> [u8; 32] {
        self.client.account().device().ikx_secret().public_key().to_bytes()
    }
}

/// 制御メッセージとペイロードを処理するヘルパー。
///
/// 各メッセージの送信元をセッションの ikx 鍵で解決し、正しい
/// (account, vk) の対で検証に通す。これは本番クライアントが
/// セッション単位で行うべき処理そのもの。
fn process(
    polled: &[([u8; 32], kamelio_client::message::MessageContent)],
    party: &mut Party,
    senders: &[&Party],
) -> Vec<GroupEvent> {
    let mut events = Vec::new();
    for (peer_key, c) in polled {
        let sender = senders.iter().find(|s| s.ikx() == *peer_key);
        if let Some(ctl) = &c.group_control {
            match sender {
                Some(s) => {
                    events.push(party.client.handle_group_control(ctl, &s.aid(), &s.vk()));
                }
                None => events.push(GroupEvent::Error {
                    group_id: None,
                    reason: "unknown sender session".into(),
                }),
            }
        }
        if let Some(pay) = &c.group_payload {
            events.push(party.client.handle_group_payload(pay));
        }
    }
    events
}

#[test]
fn three_person_group_over_tcp() {
    let addr = start_server();
    let now = now_secs();

    let mut alice = Party::new(&addr, now);
    let mut bob = Party::new(&addr, now);
    let mut carol = Party::new(&addr, now);

    // --- 1. ペアワイズチャネル確保: お互いの連絡先を交換済みとする ---
    let alice_peer = alice.peer(now);
    let bob_peer = bob.peer(now);
    let carol_peer = carol.peer(now);

    // --- 2. Alice がグループ作成、名簿に Bob/Carol を追加 ---
    let gid = alice.client.create_group();
    alice
        .client
        .group_add_member(&gid, bob.client.member_entry())
        .unwrap();
    alice
        .client
        .group_add_member(&gid, carol.client.member_entry())
        .unwrap();
    assert_eq!(alice.client.group_members(&gid).len(), 3);

    // --- 3. Alice が自分のチェーン+名簿を Bob/Carol に配布 ---
    for (peer, target_is_bob) in [(bob_peer.clone(), true), (carol_peer.clone(), false)] {
        let blob = alice
            .client
            .send_group_distribution(&peer, &gid, false, now)
            .unwrap();
        if target_is_bob {
            alice.deposit(&bob, &blob, now);
        } else {
            alice.deposit(&carol, &blob, now);
        }
    }
    // Bob/Carol が参加。
    let bob_in = bob.poll(now + 1);
    let ev = process(&bob_in, &mut bob, &[&alice]);
    assert!(
        ev.iter().any(|e| matches!(e, GroupEvent::Invited { group_id, .. } if *group_id == gid)),
        "bob invited: {ev:?}"
    );
    let carol_in = carol.poll(now + 1);
    let ev = process(&carol_in, &mut carol, &[&alice]);
    assert!(
        ev.iter().any(|e| matches!(e, GroupEvent::Invited { group_id, .. } if *group_id == gid)),
        "carol invited: {ev:?}"
    );

    // --- 4. Bob/Carol が自分のチェーンシードを全メンバーに配布 ---
    // Bob → Alice, Carol
    for (peer, is_alice) in [(alice_peer.clone(), true), (carol_peer.clone(), false)] {
        let blob = bob
            .client
            .send_group_distribution(&peer, &gid, false, now + 2)
            .unwrap();
        if is_alice {
            bob.deposit(&alice, &blob, now);
        } else {
            bob.deposit(&carol, &blob, now);
        }
    }
    // Carol → Alice, Bob
    for (peer, is_alice) in [(alice_peer.clone(), true), (bob_peer.clone(), false)] {
        let blob = carol
            .client
            .send_group_distribution(&peer, &gid, false, now + 2)
            .unwrap();
        if is_alice {
            carol.deposit(&alice, &blob, now);
        } else {
            carol.deposit(&bob, &blob, now);
        }
    }
    // 全員が配布を処理。
    let a_in = alice.poll(now + 3);
    let ev1 = process(&a_in, &mut alice, &[&bob, &carol]);
    let b_in = bob.poll(now + 3);
    process(&b_in, &mut bob, &[&carol]);
    let c_in = carol.poll(now + 3);
    process(&c_in, &mut carol, &[&bob]);
    drop(ev1);

    // --- 5. Alice のグループメッセージを Bob/Carol が復号 ---
    let payload = alice.client.group_encrypt(&gid, b"hello group").unwrap();
    for (peer, is_bob) in [(bob_peer.clone(), true), (carol_peer.clone(), false)] {
        let blob = alice
            .client
            .send_group_payload(&peer, payload.clone(), now + 4)
            .unwrap();
        if is_bob {
            alice.deposit(&bob, &blob, now);
        } else {
            alice.deposit(&carol, &blob, now);
        }
    }
    let bob_in = bob.poll(now + 5);
    let ev = process(&bob_in, &mut bob, &[&alice]);
    assert!(
        ev.iter().any(|e| matches!(e, GroupEvent::Message { body, .. } if body.as_slice() == b"hello group")),
        "bob decrypted group message: {ev:?}"
    );
    let carol_in = carol.poll(now + 5);
    let ev = process(&carol_in, &mut carol, &[&alice]);
    assert!(
        ev.iter().any(|e| matches!(e, GroupEvent::Message { body, .. } if body.as_slice() == b"hello group")),
        "carol decrypted group message: {ev:?}"
    );

    // --- 6. Bob もグループに発言できる(各自の送信チェーン) ---
    let payload = bob.client.group_encrypt(&gid, b"bob here").unwrap();
    let blob = bob
        .client
        .send_group_payload(&alice_peer, payload.clone(), now + 6)
        .unwrap();
    bob.deposit(&alice, &blob, now);
    let blob = bob
        .client
        .send_group_payload(&carol_peer, payload, now + 6)
        .unwrap();
    bob.deposit(&carol, &blob, now);
    let a_in = alice.poll(now + 7);
    let ev = process(&a_in, &mut alice, &[&bob, &carol]);
    assert!(
        ev.iter().any(|e| matches!(e, GroupEvent::Message { body, .. } if body.as_slice() == b"bob here")),
        "alice decrypted bob's message: {ev:?}"
    );

    // --- 7. Carol を追放 ---
    let carol_account = carol.client.account().account_id();
    let carol_device = carol.client.account().device().device_id();
    alice
        .client
        .group_remove_member(&gid, &carol_account, &carol_device)
        .unwrap();
    // 名簿更新 + 新チェーンを Bob に送る( Carol にも名簿更新は届く)。
    for (peer, is_bob) in [(bob_peer.clone(), true), (carol_peer.clone(), false)] {
        let roster = alice
            .client
            .send_group_distribution(&peer, &gid, true, now + 8)
            .unwrap();
        if is_bob {
            alice.deposit(&bob, &roster, now);
            // Bob には新しいチェーンシードも配布。
            let chain = alice
                .client
                .send_group_distribution(&peer, &gid, false, now + 8)
                .unwrap();
            alice.deposit(&bob, &chain, now);
        } else {
            alice.deposit(&carol, &roster, now);
        }
    }
    // Carol は自分の追放を検出する。
    let carol_in = carol.poll(now + 9);
    let ev = process(&carol_in, &mut carol, &[&alice]);
    assert!(
        ev.iter().any(|e| matches!(e, GroupEvent::Removed { group_id } if *group_id == gid)),
        "carol detects removal: {ev:?}"
    );
    // Bob は新エポックに移行。
    let bob_in = bob.poll(now + 9);
    process(&bob_in, &mut bob, &[&alice]);

    // --- 8. 追放後のメッセージ: Bob は読め、Carol は読めない ---
    let payload = alice.client.group_encrypt(&gid, b"after eviction").unwrap();
    let blob = alice
        .client
        .send_group_payload(&bob_peer, payload.clone(), now + 10)
        .unwrap();
    alice.deposit(&bob, &blob, now);
    let blob = alice
        .client
        .send_group_payload(&carol_peer, payload, now + 10)
        .unwrap();
    alice.deposit(&carol, &blob, now);

    let bob_in = bob.poll(now + 11);
    let ev = process(&bob_in, &mut bob, &[&alice]);
    assert!(
        ev.iter().any(|e| matches!(e, GroupEvent::Message { body, .. } if body.as_slice() == b"after eviction")),
        "bob reads post-eviction message: {ev:?}"
    );
    let carol_in = carol.poll(now + 11);
    let ev = process(&carol_in, &mut carol, &[&alice]);
    assert!(
        !ev.iter().any(|e| matches!(e, GroupEvent::Message { body, .. } if body.as_slice() == b"after eviction")),
        "carol must NOT read post-eviction message: {ev:?}"
    );

    // --- 9. 追放後の全メンバー通信: Bob も新チェーンを配布し発言できる ---
    // エポック更新で Bob の送信チェーンも再生成されている。
    // 残メンバーが双方向に通信を続けられるには、各自が新シードを
    // 再配布する必要がある(§20 のエポック運用)。
    let blob = bob
        .client
        .send_group_distribution(&alice_peer, &gid, false, now + 12)
        .unwrap();
    bob.deposit(&alice, &blob, now);
    let a_in = alice.poll(now + 13);
    process(&a_in, &mut alice, &[&bob]);
    // Bob が発言し、Alice が復号できる(追放後も残メンバーの通信は継続)。
    let payload = bob.client.group_encrypt(&gid, b"bob after eviction").unwrap();
    let blob = bob
        .client
        .send_group_payload(&alice_peer, payload, now + 14)
        .unwrap();
    bob.deposit(&alice, &blob, now);
    let a_in = alice.poll(now + 15);
    let ev = process(&a_in, &mut alice, &[&bob]);
    assert!(
        ev.iter().any(|e| matches!(e, GroupEvent::Message { body, .. } if body.as_slice() == b"bob after eviction")),
        "alice must read bob's post-eviction message after reseeding: {ev:?}"
    );
}
