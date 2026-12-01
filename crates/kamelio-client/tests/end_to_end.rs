//! エンドツーエンド結合テスト。
//!
//! 2 つのクライアントがメールボックスノード経由で通信する全経路:
//! バンドル検証 → KIKA → 暗号化配送 → ケイパビリティ証明での取得 →
//! 復号 → 重複排除(§7.2)→ 受領確認(Ack)。

use kamelio_client::{Client, PeerDevice};
use kamelio_core::account::Account;
use kamelio_core::mailbox::{self, MailboxOp};
use kamelio_crypto::mac::HMAC_LEN;
use kamelio_delivery::{Caps, MailboxNode};

/// ノードにメールボックスを登録し、端末のマスター秘密から
/// ケイパビリティ鍵を共有する(§18.4 の登録手続きの簡略版)。
fn register_mailbox(node: &mut MailboxNode, client: &Client, node_id: &[u8], mailbox_id: &[u8]) {
    let master = client.account().device().mailbox_master();
    let caps = Caps {
        read: *mailbox::derive_capability(master, node_id, mailbox_id, MailboxOp::Read).unwrap(),
        ack: *mailbox::derive_capability(master, node_id, mailbox_id, MailboxOp::Ack).unwrap(),
        delete: *mailbox::derive_capability(master, node_id, mailbox_id, MailboxOp::Delete).unwrap(),
    };
    node.register(mailbox_id, caps, None, 1000).unwrap();
}

/// ノードから証明つきで取得する。
fn fetch_all(
    node: &mut MailboxNode,
    client: &Client,
    node_id: &[u8],
    mailbox_id: &[u8],
    now: u64,
) -> Vec<Vec<u8>> {
    let (ch, exp) = node.issue_challenge(now);
    let master = client.account().device().mailbox_master();
    let cap = mailbox::derive_capability(master, node_id, mailbox_id, MailboxOp::Read).unwrap();
    let proof: [u8; HMAC_LEN] = mailbox::prove(&cap, mailbox_id, &mailbox::ProofRequest::Read, &ch, exp);
    node.fetch(mailbox_id, &ch, exp, &proof, now)
        .unwrap()
        .into_iter()
        .map(|e| e.blob)
        .collect()
}

#[test]
fn full_delivery_roundtrip() {
    let now = 1_700_000_000u64;

    // 2 アカウント・2 預け先ノード(§7.1)。
    let alice_account = Account::create(now).unwrap();
    let bob_account = Account::create(now).unwrap();
    let mut alice = Client::new(alice_account.account, 10, 10);
    let mut bob = Client::new(bob_account.account, 10, 10);

    let mut node_a = MailboxNode::new();
    let mut node_b = MailboxNode::new();

    // Bob のメールボックスを両ノードに登録(預け先ごとに識別子を分離、§7.2)。
    register_mailbox(&mut node_a, &bob, b"node-a", b"bob-mbox-a");
    register_mailbox(&mut node_b, &bob, b"node-b", b"bob-mbox-b");
    register_mailbox(&mut node_a, &alice, b"node-a", b"alice-mbox-a");

    // Alice は Bob のバンドルを検証してから送信(§16.2)。
    let bob_bundle = bob.issue_bundle(1, now, now + 86400).unwrap();
    bob_bundle
        .verify(&bob.account().device().verifying_key(), now)
        .unwrap();
    let bob_peer = PeerDevice {
        account: bob.account().account_id(),
        device_id: bob.account().device().device_id(),
        ikx_public: bob.account().device().ikx_secret().public_key(),
        bundle: bob_bundle,
    };

    // 送信: 両方の預け先に同じ blob を配送する(§7.2)。
    let blob = alice.send_text(&bob_peer, "hello bob, e2e!", now).unwrap();
    node_a.deposit(b"bob-mbox-a", blob.clone(), now, now + 86400).unwrap();
    node_b.deposit(b"bob-mbox-b", blob, now, now + 86400).unwrap();

    // Bob は node-a から取得して復号。
    let msgs = fetch_all(&mut node_a, &bob, b"node-a", b"bob-mbox-a", now + 10);
    assert_eq!(msgs.len(), 1);
    let events = bob.receive(&msgs[0], now + 10).unwrap();
    assert_eq!(events[0].message.content.body, "hello bob, e2e!");

    // 復号に成功したので受領確認(Ack)でノードから削除する(§7.3/§18.4)。
    {
        let (ch, exp) = node_a.issue_challenge(now + 11);
        let master = bob.account().device().mailbox_master();
        let cap = mailbox::derive_capability(master, b"node-a", b"bob-mbox-a", MailboxOp::Ack).unwrap();
        let id = kamelio_crypto::hash::sha256(&msgs[0]);
        let proof = mailbox::prove(&cap, b"bob-mbox-a", &mailbox::ProofRequest::Ack(&[id]), &ch, exp);
        assert_eq!(node_a.ack(b"bob-mbox-a", &[id], &ch, exp, &proof, now + 11).unwrap(), 1);
    }

    // 同じ blob が node-b からも届く(重複)。セッション鍵は消費済みなので
    // 復号できず、二重表示されない(§7.2/§7.3)。
    let dup = fetch_all(&mut node_b, &bob, b"node-b", b"bob-mbox-b", now + 11);
    assert_eq!(dup.len(), 1);
    assert!(bob.receive(&dup[0], now + 11).is_err());

    // 返信: Bob → Alice(node-a のみ)。
    let alice_bundle = alice.issue_bundle(1, now, now + 86400).unwrap();
    alice_bundle
        .verify(&alice.account().device().verifying_key(), now)
        .unwrap();
    let alice_peer = PeerDevice {
        account: alice.account().account_id(),
        device_id: alice.account().device().device_id(),
        ikx_public: alice.account().device().ikx_secret().public_key(),
        bundle: alice_bundle,
    };
    let reply = bob.send_text(&alice_peer, "hi alice!", now + 20).unwrap();
    node_a.deposit(b"alice-mbox-a", reply, now + 20, now + 86400).unwrap();

    let inbox = fetch_all(&mut node_a, &alice, b"node-a", b"alice-mbox-a", now + 30);
    assert_eq!(inbox.len(), 1);
    let events = alice.receive(&inbox[0], now + 30).unwrap();
    assert_eq!(events[0].message.content.body, "hi alice!");

    // 会話が続けられる(ラチェットの前進)。
    for i in 0..3 {
        let b = alice.send_text(&bob_peer, &format!("msg {i}"), now + 40).unwrap();
        node_a.deposit(b"bob-mbox-a", b, now + 40, now + 86400).unwrap();
    }
    let inbox = fetch_all(&mut node_a, &bob, b"node-a", b"bob-mbox-a", now + 50);
    assert_eq!(inbox.len(), 3);
    // 逆順で処理してもセッション層が対応する。
    for blob in inbox.iter().rev() {
        let events = bob.receive(blob, now + 50).unwrap();
        assert!(!events.is_empty());
    }
}
