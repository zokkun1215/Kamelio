//! フルシステムテスト: 2 クライアントが実際の TCP ノード経由で通信する。
//!
//! アカウント作成 → バンドル公開・検証 → ノード登録 → KIKA セッション確立 →
//! 暗号文配送 → 証明つき取得 → 復号 → Ack までの全経路(§7 / §15 / §18)。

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

/// クライアントのメールボックスをノードに登録する。
fn setup_mailbox(client: &Client, addr: &str) -> Vec<u8> {
    let master = client.account().device().mailbox_master();
    let node_id = addr.as_bytes();
    let mbox = mailbox_id_for(master, node_id).to_vec();
    let mut conn = NodeClient::connect(addr).unwrap();
    let read = *mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Read).unwrap();
    let ack = *mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Ack).unwrap();
    let delete = *mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Delete).unwrap();
    conn.register(&mbox, &read, &ack, &delete).unwrap();
    mbox
}

/// クライアントのメールボックスから全件取得して ack する。
fn fetch_and_ack(client: &Client, addr: &str, mbox: &[u8]) -> Vec<Vec<u8>> {
    let master = client.account().device().mailbox_master();
    let node_id = addr.as_bytes();
    let mut conn = NodeClient::connect(addr).unwrap();
    let read_cap = mailbox::derive_capability(master, node_id, mbox, MailboxOp::Read).unwrap();
    let ack_cap = mailbox::derive_capability(master, node_id, mbox, MailboxOp::Ack).unwrap();

    let (ch, exp) = conn.challenge().unwrap();
    let proof = mailbox::prove(&read_cap, mbox, &mailbox::ProofRequest::Read, &ch, exp);
    let envs = conn.fetch(mbox, &proof, &ch, exp).unwrap();

    if !envs.is_empty() {
        let ids: Vec<[u8; 32]> = envs
            .iter()
            .map(|(id, _)| {
                let mut out = [0u8; 32];
                out.copy_from_slice(id);
                out
            })
            .collect();
        let (ch2, exp2) = conn.challenge().unwrap();
        let proof2 = mailbox::prove(&ack_cap, mbox, &mailbox::ProofRequest::Ack(&ids), &ch2, exp2);
        conn.ack(mbox, &ids, &proof2, &ch2, exp2).unwrap();
    }
    envs.into_iter().map(|(_, blob)| blob).collect()
}

#[test]
fn two_clients_over_tcp() {
    let addr = start_server();
    // サーバーは実時刻で期限判定するので、テストも実時刻を使う。
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let alice_account = Account::create(now).unwrap();
    let bob_account = Account::create(now).unwrap();
    let mut alice = Client::new(alice_account.account, 10, 10);
    let mut bob = Client::new(bob_account.account, 10, 10);

    // 両者がノードにメールボックスを登録。
    let alice_mbox = setup_mailbox(&alice, &addr);
    let bob_mbox = setup_mailbox(&bob, &addr);

    // Alice が Bob のバンドルを(配送経路で取得した想定で)検証。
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

    // 送信 → ノードへ預け入れ。
    let blob = alice.send_text(&bob_peer, "tcp 経由の初メッセージ", now).unwrap();
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        conn.deposit(&bob_mbox, &blob, now + 86400).unwrap();
    }

    // Bob: 取得 → 復号。
    let inbox = fetch_and_ack(&bob, &addr, &bob_mbox);
    assert_eq!(inbox.len(), 1);
    let events = bob.receive(&inbox[0], now + 5).unwrap();
    assert_eq!(events[0].message.content.body, "tcp 経由の初メッセージ");

    // Bob → Alice の返信も同じ経路で。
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
    let reply = bob.send_text(&alice_peer, "届いているよ", now + 10).unwrap();
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        conn.deposit(&alice_mbox, &reply, now + 86400).unwrap();
    }
    let inbox = fetch_and_ack(&alice, &addr, &alice_mbox);
    assert_eq!(inbox.len(), 1);
    let events = alice.receive(&inbox[0], now + 15).unwrap();
    assert_eq!(events[0].message.content.body, "届いているよ");
}
