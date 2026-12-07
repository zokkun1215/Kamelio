//! ピア交換(PEX)の実 TCP 統合テスト。
//! ノードにアドレスを告知し、ノードが確かめたものだけが list_nodes で取り出せることを確認する。

use kamelio_delivery::MailboxNode;
use kamelio_net::{NodeClient, NodeServer};

type NodeHandle = std::sync::Arc<std::sync::Mutex<MailboxNode>>;

fn spawn_server() -> (String, NodeHandle) {
    // ephemeral ポートの競合を避け、固定の高ポートを順に試す。
    for port in 29600..29700u16 {
        let addr = format!("127.0.0.1:{port}");
        let probe = std::net::TcpListener::bind(&addr);
        if probe.is_err() {
            continue;
        }
        drop(probe);
        let srv = NodeServer::new(MailboxNode::new());
        let node = srv.node();
        let a = addr.clone();
        std::thread::spawn(move || {
            let _ = srv.serve(&a);
        });
        // 起動待ち
        std::thread::sleep(std::time::Duration::from_millis(100));
        return (addr, node);
    }
    panic!("no free port");
}

#[test]
fn pex_announce_and_list_over_tcp() {
    let (addr, node) = spawn_server();
    let mut client = NodeClient::connect(&addr).expect("connect");

    // 告知しただけでは一覧に現れない(ノードが確かめるまで保留)
    client
        .announce_nodes(&[
            "peer1.example.com:9000".to_string(),
            "xzyabc.onion:9393".to_string(),
        ])
        .expect("announce");
    let listed = client.list_nodes().expect("list");
    assert!(listed.is_empty());
    // ノードがつながることを確かめたら一覧に現れる
    node.lock().unwrap().peer_reachable("peer1.example.com:9000", 1);
    let listed = client.list_nodes().expect("list");
    assert!(listed.contains(&"peer1.example.com:9000".to_string()));
    assert!(!listed.contains(&"xzyabc.onion:9393".to_string()));

    // 不正形式はテーブルに入らない
    client
        .announce_nodes(&["not-a-valid-addr".to_string()])
        .expect("announce2");
    let listed = client.list_nodes().expect("list2");
    assert!(!listed.contains(&"not-a-valid-addr".to_string()));

    // 別クライアントからも見える(ノード間で共有される状態)
    let mut client2 = NodeClient::connect(&addr).expect("connect2");
    let listed2 = client2.list_nodes().expect("list3");
    assert!(listed2.contains(&"peer1.example.com:9000".to_string()));
}
