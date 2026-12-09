//! 分散モデレーションのシステムテスト(docs/spec/moderation.md)。
//!
//! ModList/ModFlag が実 TCP ノードのオブジェクトストアを通り、取得側で
//! 署名検証・累積適用・タイムライン同期 API に載ることを確認する。

use kamelio_client::moderation::{
    apply_mod_list_versions, distribute_mod_flag, fetch_mod_flag_objects, mod_flag_key,
    MAX_MOD_FLAGS_PER_ACCOUNT, MAX_MOD_FLAG_OBJECT_BYTES,
};
use kamelio_client::social::kinds;
use kamelio_client::Client;
use kamelio_core::account::Account;
use kamelio_core::objects::{ModTarget, MOD_CATEGORY_SPAM};
use kamelio_delivery::MailboxNode;
use kamelio_net::protocol::{Request, Response};
use kamelio_net::{NodeClient, NodeServer};
use std::io::{Read, Write};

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
fn moderation_objects_over_tcp() {
    let addr = start_server();
    let now = now_secs();

    let alice_account = Account::create(now).unwrap();
    let bob_account = Account::create(now).unwrap();
    let mut alice = Client::new(alice_account.account, 4, 4);
    let mut bob = Client::new(bob_account.account, 4, 4);
    let alice_aid = alice.account().account_id();

    // 発見用のルート鍵と、フラグの端末検証に使う端末リストを公開する。
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        alice.publish_root_key(&mut conn, now, now + 86400).unwrap();
        alice
            .publish_device_list(&mut conn, 1, now, 14 * 24 * 3600, now + 86400)
            .unwrap();
    }

    // --- ModList: add を積んだ版 1 を公開し、Bob が取得・累積適用する ---
    let blocked = ModTarget::account([9u8; 32]);
    let envelope = alice
        .prepare_mod_list_update(std::slice::from_ref(&blocked), &[], now + 1)
        .unwrap()
        .expect("first mod list update");
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        Client::distribute_mod_list(
            &mut conn,
            &alice_aid,
            &envelope,
            alice.own_mod_list().seq,
            now + 86400,
        )
        .unwrap();
    }
    let fetched_v1 = {
        let mut conn = NodeClient::connect(&addr).unwrap();
        bob.fetch_mod_list_by_account(&mut conn, &alice_aid)
            .unwrap()
            .expect("mod list v1")
    };
    assert_eq!(fetched_v1.seq, 1);
    let state = apply_mod_list_versions([&fetched_v1]).unwrap();
    assert!(state.contains_account(&[9u8; 32]));

    // del を積んだ版 2 は累積表現なので、最新版だけからでも現状態が空に戻る。
    let envelope_v2 = alice
        .prepare_mod_list_update(&[], &[blocked], now + 2)
        .unwrap()
        .expect("mod list delete update");
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        Client::distribute_mod_list(&mut conn, &alice_aid, &envelope_v2, 2, now + 86400).unwrap();
    }
    let fetched_v2 = {
        let mut conn = NodeClient::connect(&addr).unwrap();
        bob.fetch_mod_list_by_account(&mut conn, &alice_aid)
            .unwrap()
            .expect("mod list v2")
    };
    assert_eq!(fetched_v2.seq, 2);
    assert!(apply_mod_list_versions([&fetched_v2]).unwrap().is_empty());

    // --- ModFlag: 不変オブジェクトとして配布し、端末リストで検証する ---
    let target = ModTarget::post([7u8; 32]);
    let flag_envelope = alice
        .publish_mod_flag(&target, MOD_CATEGORY_SPAM, "spam post", now + 3)
        .unwrap();
    let expected_key = mod_flag_key(&alice_aid, &flag_envelope);
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        distribute_mod_flag(&mut conn, &alice_aid, &flag_envelope, now + 86400).unwrap();
        // 内容アドレスの不変オブジェクトなので、同じ内容の再公開は期限延長として受理される。
        distribute_mod_flag(&mut conn, &alice_aid, &flag_envelope, now + 90000).unwrap();
        // 正規でない形のキーはノードが拒否する。
        assert!(conn
            .put_object(kinds::MOD_FLAG, b"short", 1, &flag_envelope, now + 86400)
            .is_err());
    }
    let raw = {
        let mut conn = NodeClient::connect(&addr).unwrap();
        fetch_mod_flag_objects(&mut conn, &alice_aid).unwrap()
    };
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0].0, expected_key);

    let verified = {
        let mut conn = NodeClient::connect(&addr).unwrap();
        bob.fetch_verified_mod_flags(
            &mut conn,
            &alice_aid,
            &alice.account().root().verifying_key(),
            now + 10,
        )
        .unwrap()
    };
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].object.payload.target, [7u8; 32]);
    assert_eq!(verified[0].object.payload.category, MOD_CATEGORY_SPAM);

    // フォロー中アカウントのフラグは投稿と同じ同期単位の API に載る。
    bob.follow(alice_aid);
    let timeline = {
        let mut conn = NodeClient::connect(&addr).unwrap();
        bob.fetch_timeline_with_moderation(&mut conn)
    };
    assert_eq!(timeline.len(), 1);
    assert_eq!(timeline[0].0, alice_aid);
    assert!(timeline[0].1.posts.is_empty());
    assert_eq!(timeline[0].1.mod_flags.len(), 1);
}

#[test]
fn mod_flag_fetch_pages_beyond_single_list_page() {
    let addr = start_server();
    let now = now_secs();
    let account = [7u8; 32];

    // 1 ページ(512 件)を越える件数でも、 inclusive な start の重複を除いて
    // 次ページへ進めることを確認する。内容アドレスさえ合えばよいので、
    // このテストでは署名を伴わない小さなオブジェクトを使う。
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        for i in 0u32..600 {
            let object = i.to_be_bytes();
            let key = mod_flag_key(&account, &object);
            conn.put_object(kinds::MOD_FLAG, &key, 1, &object, now + 86400)
                .unwrap();
        }
        // 形は 64 バイトでも内容ハッシュに合わないキーは拒否する。
        // 版 1 以外も拒否する(大きな版番号を先に置いて正当な公開を隠せないように)。
        let object = 999u32.to_be_bytes();
        let bad_key = vec![0u8; 64];
        assert!(conn
            .put_object(kinds::MOD_FLAG, &bad_key, 1, &object, now + 86400)
            .is_err());
        let key = mod_flag_key(&account, &object);
        assert!(conn
            .put_object(kinds::MOD_FLAG, &key, 2, &object, now + 86400)
            .is_err());
    }

    let mut conn = NodeClient::connect(&addr).unwrap();
    let got = fetch_mod_flag_objects(&mut conn, &account).unwrap();
    assert_eq!(got.len(), 600);
    let unique: std::collections::HashSet<_> = got.iter().map(|(key, _, _)| key).collect();
    assert_eq!(unique.len(), 600);
}

#[test]
fn mod_flag_batch_duplicates_are_deduplicated() {
    // 悪意ある・壊れたノードが batch 応答に同じキーを重ねて返しても、
    // 1 つのフラグを複数件として数えないことを確認する。
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let account = [8u8; 32];
    let object = b"flag".to_vec();
    let key = mod_flag_key(&account, &object);
    let server_key = key.clone();
    let server_object = object.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut list_calls = 0usize;
        loop {
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).unwrap();
            let request = Request::decode(&body).unwrap();
            let (response, done) = match &request {
                Request::ListObjects { kind, prefix, .. } => {
                    assert_eq!(*kind, kinds::MOD_FLAG);
                    assert_eq!(prefix.as_slice(), &account[..]);
                    list_calls += 1;
                    let keys = if list_calls == 1 {
                        vec![(server_key.clone(), 1)]
                    } else {
                        Vec::new()
                    };
                    (Response::Keys { keys }, false)
                }
                Request::GetObjects { kind, keys } => {
                    assert_eq!(*kind, kinds::MOD_FLAG);
                    assert_eq!(keys.len(), 1);
                    assert_eq!(keys[0], server_key);
                    let item = (server_key.clone(), 1, server_object.clone());
                    (
                        Response::Objects {
                            items: vec![item.clone(), item],
                        },
                        true,
                    )
                }
                _ => panic!("unexpected request in duplicate test"),
            };
            let payload = response.encode().unwrap();
            let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
            stream.write_all(&len).unwrap();
            stream.write_all(&payload).unwrap();
            if done {
                break;
            }
        }
    });

    let mut conn = NodeClient::connect(&addr).unwrap();
    let got = fetch_mod_flag_objects(&mut conn, &account).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, key);
    server.join().unwrap();
}

#[test]
fn mod_flag_fetch_budget_includes_discarded_objects() {
    // 不正な oversized オブジェクトも受信バイト上限に計上する回帰テスト。
    // 4095 件の oversized(受信計上・結果破棄)の後に構造上正当な 1 件を置き、
    // 予算を使い切った後なので後者が返らないことを確認する。
    fn object_for(index: u32, len: usize) -> Vec<u8> {
        let mut object = vec![0u8; len];
        object[..4].copy_from_slice(&index.to_be_bytes());
        object
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let account = [9u8; 32];
    let oversized_len = MAX_MOD_FLAG_OBJECT_BYTES + 1;
    let oversized_count = MAX_MOD_FLAGS_PER_ACCOUNT - 1;
    let valid_object = vec![7u8; MAX_MOD_FLAG_OBJECT_BYTES];
    let valid_key = mod_flag_key(&account, &valid_object);
    let mut ordered_keys = Vec::new();
    let mut key_index = std::collections::HashMap::new();
    for i in 0..oversized_count {
        let object = object_for(i as u32, oversized_len);
        let key = mod_flag_key(&account, &object);
        key_index.insert(key.clone(), i as u32);
        ordered_keys.push(key);
    }
    ordered_keys.push(valid_key.clone());

    let server_keys = ordered_keys.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut list_calls = 0usize;
        loop {
            let mut len_buf = [0u8; 4];
            if stream.read_exact(&mut len_buf).is_err() {
                break;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            if stream.read_exact(&mut body).is_err() {
                break;
            }
            let request = Request::decode(&body).unwrap();
            let response = match &request {
                Request::ListObjects { kind, prefix, .. } => {
                    assert_eq!(*kind, kinds::MOD_FLAG);
                    assert_eq!(prefix.as_slice(), &account[..]);
                    list_calls += 1;
                    let keys = if list_calls == 1 {
                        server_keys.iter().cloned().map(|k| (k, 1)).collect()
                    } else {
                        Vec::new()
                    };
                    Response::Keys { keys }
                }
                Request::GetObjects { kind, keys } => {
                    assert_eq!(*kind, kinds::MOD_FLAG);
                    let mut items = Vec::new();
                    for key in keys {
                        if key == &valid_key {
                            items.push((key.clone(), 1, valid_object.clone()));
                        } else if let Some(index) = key_index.get(key) {
                            items.push((key.clone(), 1, object_for(*index, oversized_len)));
                        }
                    }
                    Response::Objects { items }
                }
                _ => panic!("unexpected request in byte budget test"),
            };
            let payload = response.encode().unwrap();
            let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
            if stream.write_all(&len).is_err() || stream.write_all(&payload).is_err() {
                break;
            }
        }
    });

    let mut conn = NodeClient::connect(&addr).unwrap();
    let got = fetch_mod_flag_objects(&mut conn, &account).unwrap();
    assert!(got.is_empty());
    // モックサーバは次のリクエストを read して待つので、接続を閉じて終わらせる。
    drop(conn);
    server.join().unwrap();
}
