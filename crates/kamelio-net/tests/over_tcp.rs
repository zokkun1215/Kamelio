//! 実際の TCP 接続を通したノードとの通信テスト。

use kamelio_core::mailbox::{self, MailboxOp};
use kamelio_delivery::MailboxNode;
use kamelio_net::protocol::mailbox_id_for;
use kamelio_net::{NodeClient, NodeServer};

fn start_server() -> String {
    // ポート 0 で OS に空きポートを選ばせるため、一度バインドしてアドレスを得る。
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);

    let server = NodeServer::new(MailboxNode::new());
    let server_addr = addr.clone();
    std::thread::spawn(move || {
        let _ = server.serve(&server_addr);
    });
    // サーバー起動を待つ。
    for _ in 0..50 {
        if std::net::TcpStream::connect(&addr).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    addr
}

#[test]
fn full_tcp_roundtrip() {
    let addr = start_server();
    let master = [42u8; 32];
    let node_id = addr.as_bytes();
    let mbox = mailbox_id_for(&master, node_id).to_vec();

    let mut client = NodeClient::connect(&addr).unwrap();

    // 登録(§18.4 のケイパビリティ共有)。
    let read = *mailbox::derive_capability(&master, node_id, &mbox, MailboxOp::Read).unwrap();
    let ack = *mailbox::derive_capability(&master, node_id, &mbox, MailboxOp::Ack).unwrap();
    let delete = *mailbox::derive_capability(&master, node_id, &mbox, MailboxOp::Delete).unwrap();
    client.register(&mbox, &read, &ack, &delete).unwrap();

    // 誰でも(送信側)預けられる。
    let expiry = 4_000_000_000u64;
    let id = client.deposit(&mbox, b"encrypted payload", expiry).unwrap();

    // 取得: チャレンジ→証明→fetch。
    let (ch, exp) = client.challenge().unwrap();
    let proof = mailbox::prove(&read, &mbox, &mailbox::ProofRequest::Read, &ch, exp);
    let envs = client.fetch(&mbox, &proof, &ch, exp).unwrap();
    assert_eq!(envs.len(), 1);
    assert_eq!(envs[0].1, b"encrypted payload");

    // Ack で削除。
    let (ch2, exp2) = client.challenge().unwrap();
    let proof2 = mailbox::prove(&ack, &mbox, &mailbox::ProofRequest::Ack(&[id]), &ch2, exp2);
    assert_eq!(client.ack(&mbox, &[id], &proof2, &ch2, exp2).unwrap(), 1);

    // もう空。
    let (ch3, exp3) = client.challenge().unwrap();
    let proof3 = mailbox::prove(&read, &mbox, &mailbox::ProofRequest::Read, &ch3, exp3);
    assert!(client.fetch(&mbox, &proof3, &ch3, exp3).unwrap().is_empty());
}

#[test]
fn wrong_proof_rejected_over_tcp() {
    let addr = start_server();
    let master = [42u8; 32];
    let node_id = addr.as_bytes();
    let mbox = mailbox_id_for(&master, node_id).to_vec();

    let mut client = NodeClient::connect(&addr).unwrap();
    let read = *mailbox::derive_capability(&master, node_id, &mbox, MailboxOp::Read).unwrap();
    let ack = *mailbox::derive_capability(&master, node_id, &mbox, MailboxOp::Ack).unwrap();
    let delete = *mailbox::derive_capability(&master, node_id, &mbox, MailboxOp::Delete).unwrap();
    client.register(&mbox, &read, &ack, &delete).unwrap();
    client.deposit(&mbox, b"x", 4_000_000_000).unwrap();

    // 悪意あるクライアント: read ではなく delete 操作として計算した証明や、
    // 別マスターの鍵では読めない。
    let (ch, exp) = client.challenge().unwrap();
    let evil_master = [0u8; 32];
    let evil_cap = mailbox::derive_capability(&evil_master, node_id, &mbox, MailboxOp::Read).unwrap();
    let bad_proof = mailbox::prove(&evil_cap, &mbox, &mailbox::ProofRequest::Read, &ch, exp);
    assert!(client.fetch(&mbox, &bad_proof, &ch, exp).is_err());

    // 失敗した証明は記録されない(HMAC は総当たり不能、第三者に使用済み記録を
    // 増やさせない)。正しい証明は一度だけ通り、再使用は拒否される。
    let good = mailbox::prove(&read, &mbox, &mailbox::ProofRequest::Read, &ch, exp);
    assert!(client.fetch(&mbox, &good, &ch, exp).is_ok());
    assert!(client.fetch(&mbox, &good, &ch, exp).is_err());
}

#[test]
fn registration_solves_pow_when_node_requires_it() {
    // 計算証明(§23.5)を要求するノード。クライアントは要求を受けて自動で解き直す。
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);
    let mut node = MailboxNode::new();
    node.set_register_pow_bits(14);
    let server = NodeServer::new(node);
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
    let mut client = NodeClient::connect(&addr).unwrap();
    let master = [9u8; 32];
    let node_id = addr.as_bytes();
    let mbox = mailbox_id_for(&master, node_id).to_vec();
    let read = *mailbox::derive_capability(&master, node_id, &mbox, MailboxOp::Read).unwrap();
    let ack = *mailbox::derive_capability(&master, node_id, &mbox, MailboxOp::Ack).unwrap();
    let delete = *mailbox::derive_capability(&master, node_id, &mbox, MailboxOp::Delete).unwrap();
    client.register(&mbox, &read, &ack, &delete).unwrap();
    // 登録できたので預け入れも通る。
    client.deposit(&mbox, b"hello", 4_000_000_000).unwrap();
}
