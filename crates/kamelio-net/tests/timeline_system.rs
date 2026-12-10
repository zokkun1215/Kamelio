//! タイムライン統合テスト(§19): 端末リスト配布から連鎖検証まで。
//!
//! Alice が端末リストと投稿を公開し、Bob がフォローして
//! 検証済みタイムラインを収集するまでを実 TCP ノード経由で証明する。
//! なりすまし投稿(連鎖に入らないもの)が除外されることも確認する。

use kamelio_client::{Client, social};
use kamelio_core::account::Account;
use kamelio_delivery::MailboxNode;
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

#[test]
fn verified_timeline_over_tcp() {
    let addr = start_server();
    let now = now_secs();

    let alice_account = Account::create(now).unwrap();
    let bob_account = Account::create(now).unwrap();
    let mut alice = Client::new(alice_account.account, 10, 10);
    let mut bob = Client::new(bob_account.account, 10, 10);

    let alice_aid = alice.account().account_id();
    let alice_dev = alice.account().device().device_id();

    // --- Alice: 端末リストと投稿を公開 ---
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        alice
            .publish_device_list(&mut conn, 1, now, 14 * 24 * 3600, now + 86400)
            .unwrap();
        for (i, text) in ["post one", "post two", "post three"].iter().enumerate() {
            let bytes = alice.publish_post(text, "public", now + i as u64).unwrap();
            let (seq, _) = alice.feed_sequence();
            Client::distribute_post(
                &mut conn,
                &alice_aid,
                &alice_dev,
                seq - 1, // publish_post 後の export はインクリメント済み
                &bytes,
                now + 86400,
            )
            .unwrap();
        }
    }

    // --- Bob: フォローして検証済みタイムライン収集 ---
    bob.follow(alice_aid);
    let mut root_vks = std::collections::HashMap::new();
    root_vks.insert(alice_aid, alice.account().root().verifying_key());
    let timeline = {
        let mut conn = NodeClient::connect(&addr).unwrap();
        bob.fetch_verified_timeline(&mut conn, &root_vks, now + 10)
    };
    assert_eq!(timeline.len(), 3, "all three posts verified: {timeline:?}");
    assert_eq!(timeline[0].2, "post one");
    assert_eq!(timeline[1].2, "post two");
    assert_eq!(timeline[2].2, "post three");
    // 連番は連鎖順。
    assert!(timeline[0].1 < timeline[1].1);
    assert!(timeline[1].1 < timeline[2].1);

    // --- なりすまし投稿の混入: Eve が同じアカウント名義で偽造 ---
    let eve_account = Account::create(now).unwrap();
    let mut eve = Client::new(eve_account.account, 10, 10);
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        // Eve の鍵で署名した偽投稿を alice のキー空間に直接 put する攻撃。
        let fake = eve.publish_post("fake post by eve", "public", now + 5).unwrap();
        // alice の連番 3 の次として紛れ込ませる。
        let key = social::post_key(&alice_aid, &alice_dev, 99);
        conn.put_object(social::kinds::POST, &key, 1, &fake, now + 86400)
            .unwrap();
    }
    let timeline2 = {
        let mut conn = NodeClient::connect(&addr).unwrap();
        bob.fetch_verified_timeline(&mut conn, &root_vks, now + 20)
    };
    // 偽投稿は alice の端末リストにない鍵で署名されているため除外。
    assert_eq!(timeline2.len(), 3, "forged post excluded: {timeline2:?}");
    assert!(!timeline2.iter().any(|(_, _, c)| c.contains("fake")));
}


#[test]
fn unquarantined_listed_post_is_reindexed_by_lock_free_helper() {
    // 拒否解除の再走査は set_denied_* のロック内では行われず、材料を集めた後の
    // kamelio-net ヘルパーが署名を確かめて索引へ戻す回帰テスト。
    let now = now_secs();
    let alice_account = Account::create(now).unwrap();
    let mut alice = Client::new(alice_account.account, 4, 4);
    let aid = alice.account().account_id();
    let dev = alice.account().device().device_id();
    let exp = now + 86400;

    let devices = alice.account().initial_device_list(now, 30 * 86400);
    let devices = kamelio_core::objects::SignedObject::sign(devices, alice.account().root().signing_key())
        .unwrap()
        .encode_envelope()
        .unwrap();
    let post = alice.publish_post("restored listed post", "listed", now).unwrap();
    let post_key = social::post_key(&aid, &dev, 1);

    let mut node = MailboxNode::new();
    node.put_object(
        social::kinds::ROOT_KEY,
        &aid,
        1,
        alice.account().root().verifying_key().to_bytes(),
        exp,
        now,
        true,
    )
    .unwrap();
    node.put_object(social::kinds::DEVICE_LIST, &aid, 1, devices, exp, now, false)
        .unwrap();
    node.put_object(social::kinds::POST, &post_key, 1, post, exp, now, true)
        .unwrap();
    // 起動時の再構築では隔離中の投稿を索引に入れない状態を作る。
    let quarantined = node.set_denied_prefixes(vec![aid.to_vec()], now);
    assert!(quarantined.is_empty());
    let server = NodeServer::new(node);
    let node = server.node();

    let restored = {
        let mut n = node.lock().unwrap();
        assert!(n.list_recent(None, now + 1).is_empty());
        n.set_denied_prefixes(Vec::new(), now + 1)
    };
    assert_eq!(restored, vec![post_key.clone()]);
    // ロックを解放した後のヘルパーを呼ぶまでは索引へ戻らない。
    assert!(node.lock().unwrap().list_recent(None, now + 1).is_empty());
    kamelio_net::reindex_restored_posts(&node, &restored);
    assert!(node
        .lock()
        .unwrap()
        .list_recent(None, now + 1)
        .iter()
        .any(|(key, _)| *key == post_key));
}
