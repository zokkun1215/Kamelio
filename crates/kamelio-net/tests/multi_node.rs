//! マルチノード E2E テスト(§7.2)。
//!
//! 受信者が複数ノードにメールボックスを持ち、送信者が全預け先に配送する
//! 冗長構成を検証する:
//! - 各ノードが独立にエンベロープを保管・返却する
//! - 同一暗号文の重複取得はクライアント側で重複検出される
//! - 片方のノードが落ちても(=取得しない)もう片方で受信できる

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

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn duplicate_delivery_across_two_nodes_detected() {
    let addr1 = start_server();
    let addr2 = start_server();
    let now = now();

    let alice_account = Account::create(now).unwrap();
    let bob_account = Account::create(now).unwrap();
    let mut alice = Client::new(alice_account.account, 5, 5);
    let mut bob = Client::new(bob_account.account, 5, 5);

    // Bob は 2 つのノードにメールボックスを持つ(§7.2 の冗長構成)。
    let bob_mbox1 = setup_mailbox(&bob, &addr1);
    let bob_mbox2 = setup_mailbox(&bob, &addr2);
    // メールボックス ID はノード ID に束縛されるため、ノードごとに異なる。
    assert_ne!(bob_mbox1, bob_mbox2);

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

    // 送信者は同じ blob を全預け先に配送する(§7.2)。
    let blob = alice.send_text(&bob_peer, "冗長配送テスト", now).unwrap();
    for (addr, mbox) in [(&addr1, &bob_mbox1), (&addr2, &bob_mbox2)] {
        let mut conn = NodeClient::connect(addr).unwrap();
        conn.deposit(mbox, &blob, now + 86400).unwrap();
    }

    // ノード 1 から取得: 正しく復号される。
    let inbox1 = fetch_and_ack(&bob, &addr1, &bob_mbox1);
    assert_eq!(inbox1.len(), 1);
    let events = bob.receive(&inbox1[0], now + 5).unwrap();
    assert_eq!(events[0].message.content.body, "冗長配送テスト");
    assert!(!events[0].message.duplicate);

    // ノード 2 から取得: 同一 blob は初期メッセージのリプレイとして拒否される。
    // セッションは再構築されずメッセージも再処理されない(fail-closed)。
    // アプリケーションは冗長配送では SessionReplay/DuplicateMessage を
    // benign な重複として扱い、黙って落とすこと。
    use kamelio_client::ClientError;
    let inbox2 = fetch_and_ack(&bob, &addr2, &bob_mbox2);
    assert_eq!(inbox2.len(), 1);
    let result = bob.receive(&inbox2[0], now + 6);
    assert!(
        matches!(
            result,
            Err(ClientError::SessionReplay) | Err(ClientError::DuplicateMessage)
        ),
        "redundant delivery must be rejected as replay, got: {result:?}"
    );
}

#[test]
fn single_node_failure_still_delivers() {
    // 冗長構成で片方のノードを使わない(=障害相当)場合でも、
    // もう一方のノードだけで受信できることを確認する。
    let addr1 = start_server();
    let addr2 = start_server();
    let now = now();

    let alice_account = Account::create(now).unwrap();
    let bob_account = Account::create(now).unwrap();
    let mut alice = Client::new(alice_account.account, 5, 5);
    let mut bob = Client::new(bob_account.account, 5, 5);

    let bob_mbox1 = setup_mailbox(&bob, &addr1);
    let bob_mbox2 = setup_mailbox(&bob, &addr2);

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

    let blob = alice.send_text(&bob_peer, "failover", now).unwrap();
    for (addr, mbox) in [(&addr1, &bob_mbox1), (&addr2, &bob_mbox2)] {
        let mut conn = NodeClient::connect(addr).unwrap();
        conn.deposit(mbox, &blob, now + 86400).unwrap();
    }

    // ノード 1 は「落ちた」として取得しない。ノード 2 だけで受信できる。
    let inbox = fetch_and_ack(&bob, &addr2, &bob_mbox2);
    assert_eq!(inbox.len(), 1);
    let events = bob.receive(&inbox[0], now + 5).unwrap();
    assert_eq!(events[0].message.content.body, "failover");
}
