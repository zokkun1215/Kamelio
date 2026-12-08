//! バッチ取得(get_objects / list_objects_multi)の TCP 統合テスト。

use kamelio_delivery::MailboxNode;
use kamelio_net::protocol::{objkind, MAX_MULTI_PER_PREFIX};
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

fn post_key(author: u8, device: u8, seq: u64) -> Vec<u8> {
    kamelio_net::protocol::post_key(&[author; 32], &[device; 16], seq)
}

fn put_post(client: &mut NodeClient, key: &[u8], body: &[u8]) {
    // 投稿は不変オブジェクト(版は常に 1)。内容アドレスではないので版を 1 にする。
    client
        .put_object(objkind::POST, key, 1, body, now_secs() + 86400)
        .unwrap();
}

#[test]
fn get_objects_returns_present_in_request_order() {
    let addr = start_server();
    let mut client = NodeClient::connect(&addr).unwrap();

    let k1 = post_key(1, 1, 1);
    let k2 = post_key(1, 1, 2);
    let k3 = post_key(1, 1, 3);
    put_post(&mut client, &k1, b"post-1");
    put_post(&mut client, &k2, b"post-2");
    put_post(&mut client, &k3, b"post-3");

    // 在るものだけが要求の順で返る(無いキーは抜ける)。
    let missing = post_key(9, 9, 9);
    let items = client
        .get_objects(objkind::POST, &[k2.clone(), missing, k1.clone()])
        .unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].0, k2);
    assert_eq!(items[0].2, b"post-2");
    assert_eq!(items[1].0, k1);
    assert_eq!(items[1].2, b"post-1");

    // 空の要求は空の応答。
    assert!(client.get_objects(objkind::POST, &[]).unwrap().is_empty());
}

#[test]
fn get_objects_response_budget_omits_overflow() {
    let addr = start_server();
    let mut client = NodeClient::connect(&addr).unwrap();

    // 応答バジェット(1.5 MiB)を超える大きさのオブジェクトを複数置く。
    // 添付は内容アドレス検査があるので、検査のない PROFILE kind で代わりに試す
    // (バジェット制御は kind に依らない)。
    // ただし個のオブジェクトの上限があるため、バジェットぎりぎりのサイズは
    // 複数の中サイズで再現する。
    let chunk = vec![0u8; 200 * 1024];
    let mut keys = Vec::new();
    for i in 0..10u8 {
        let key = vec![i; 32];
        client
            .put_object(objkind::PROFILE, &key, 1, &chunk, now_secs() + 86400)
            .unwrap();
        keys.push(key);
    }
    let items = client.get_objects(objkind::PROFILE, &keys).unwrap();
    // 1.5 MiB / 200 KiB = 7.5 → 7 件まで(8 件目でバジェットを超える)。
    assert_eq!(items.len(), 7);
    // 先頭から順に入っている。
    for (i, item) in items.iter().enumerate() {
        assert_eq!(item.0, keys[i]);
    }
}

#[test]
fn list_objects_multi_matches_single_listing() {
    let addr = start_server();
    let mut client = NodeClient::connect(&addr).unwrap();

    // 2 人の著者・3 端末にまたがる投稿。
    let author_a = 1u8;
    let author_b = 2u8;
    for seq in 0..5u64 {
        put_post(&mut client, &post_key(author_a, 1, seq), b"a1");
        put_post(&mut client, &post_key(author_a, 2, seq), b"a2");
        put_post(&mut client, &post_key(author_b, 1, seq), b"b1");
    }

    let prefix_a1 = [&[author_a; 32][..], &[1u8; 16][..]].concat();
    let prefix_a2 = [&[author_a; 32][..], &[2u8; 16][..]].concat();
    let prefix_b1 = [&[author_b; 32][..], &[1u8; 16][..]].concat();

    let results = client
        .list_objects_multi(
            objkind::POST,
            &[
                (prefix_a1.clone(), None),
                (prefix_b1.clone(), None),
                (prefix_a2.clone(), None),
            ],
        )
        .unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].len(), 5);
    assert_eq!(results[1].len(), 5);
    assert_eq!(results[2].len(), 5);

    // 単発の列挙と一致する。
    let single = client.list_objects(objkind::POST, &prefix_a1).unwrap();
    assert_eq!(results[0], single);

    // 開始キーを指定した分は単発の list_objects_from と一致する(開始は含む)。
    let from_key = post_key(author_a, 1, 3);
    let results = client
        .list_objects_multi(objkind::POST, &[(prefix_a1.clone(), Some(from_key.clone()))])
        .unwrap();
    let single_from = client
        .list_objects_from(objkind::POST, &prefix_a1, Some(&from_key))
        .unwrap();
    assert_eq!(results[0], single_from);
    assert_eq!(results[0].len(), 2); // seq 3, 4
}

#[test]
fn list_objects_multi_caps_per_prefix() {
    let addr = start_server();
    let mut client = NodeClient::connect(&addr).unwrap();

    // MAX_MULTI_PER_PREFIX より多い投稿を 1 プレフィックスに置く。
    let author = 7u8;
    let device = 3u8;
    let total = MAX_MULTI_PER_PREFIX + 10;
    for seq in 0..total as u64 {
        put_post(&mut client, &post_key(author, device, seq), b"x");
    }
    let prefix = [&[author; 32][..], &[device; 16][..]].concat();
    let results = client
        .list_objects_multi(objkind::POST, &[(prefix.clone(), None)])
        .unwrap();
    assert_eq!(results[0].len(), MAX_MULTI_PER_PREFIX);

    // 続きは開始キーを進めて取り直せる。開始は包含なので、最後のキーそのものを
    // 指定すると重複するだけで抜けはない。
    let last = results[0].last().unwrap().0.clone();
    let results2 = client
        .list_objects_multi(objkind::POST, &[(prefix.clone(), Some(last))])
        .unwrap();
    // 残り 10 件 + 重複する最後の 1 件。
    assert_eq!(results2[0].len(), 11);
}
