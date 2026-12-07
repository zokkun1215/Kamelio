//! SNS システムテスト: ノード経由での公開オブジェクト配布(§7.2/§19.1)。
//!
//! 従来はコンタクトカード(手渡し)でしかバンドルを入手できなかったが、
//! このテストではノード公開バンドルだけで初回コンタクトを完結させる:
//!
//! 1. Alice がプロフィールとバンドルをノードに公開
//! 2. Bob がノードから取得・検証し、KIKA セッションを開始
//! 3. Alice が公開投稿をノードに配布
//! 4. Bob が列挙・取得し、FeedVerifier で連鎖検証

use kamelio_client::feed::{FeedVerifier, PostVerdict};
use kamelio_client::social::{self, kinds};
use kamelio_client::{Client, PeerDevice};
use kamelio_core::account::Account;
use kamelio_core::mailbox::{self, MailboxOp};
use kamelio_core::objects::SignedObject;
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

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn sns_distribution_over_tcp() {
    let addr = start_server();
    let now = now_secs();

    let alice_account = Account::create(now).unwrap();
    let bob_account = Account::create(now).unwrap();
    let mut alice = Client::new(alice_account.account, 10, 10);
    let mut bob = Client::new(bob_account.account, 10, 10);

    // --- 1. Alice がプロフィールとバンドルを公開 ---
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        alice
            .publish_profile(&mut conn, "Alice", "P2P からこんにちは", 1, now, now + 86400)
            .unwrap();
        alice
            .publish_bundle(&mut conn, 1, now, now + 86400)
            .unwrap();
    }

    // --- 2. Bob がノードからプロフィールとバンドルを取得・検証 ---
    let alice_aid = alice.account().account_id();
    let alice_dev = alice.account().device().device_id();
    let (bundle, display_name) = {
        let mut conn = NodeClient::connect(&addr).unwrap();
        let prof = Client::fetch_profile(
            &mut conn,
            &alice_aid,
            &alice.account().root().verifying_key(),
        )
        .unwrap()
        .expect("profile published");
        assert_eq!(prof.0, 1);
        let b = Client::fetch_bundle(
            &mut conn,
            &alice_aid,
            &alice_dev,
            &alice.account().device().verifying_key(),
            now,
        )
        .unwrap()
        .expect("bundle published");
        (b, prof.1)
    };
    assert_eq!(display_name, "Alice");

    // コンタクトカードなしで初回コンタクト:取得バンドルで KIKA を開始。
    let alice_peer = PeerDevice {
        account: alice_aid,
        device_id: alice_dev,
        ikx_public: alice.account().device().ikx_secret().public_key(),
        bundle,
    };
    let alice_mbox = setup_mailbox(&alice, &addr);
    let blob = bob
        .send_text(&alice_peer, "ノード公開バンドルからの初メッセージ", now + 5)
        .unwrap();
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        conn.deposit(&alice_mbox, &blob, now + 86400).unwrap();
    }
    let inbox = fetch_and_ack(&alice, &addr, &alice_mbox);
    assert_eq!(inbox.len(), 1);
    let events = alice.receive(&inbox[0], now + 10).unwrap();
    assert_eq!(
        events[0].message.content.body,
        "ノード公開バンドルからの初メッセージ"
    );

    // --- 3. Alice が公開投稿をノードに配布 ---
    let post_bytes = alice.publish_post("最初の公開投稿", "public", now + 20).unwrap();
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        Client::distribute_post(
            &mut conn,
            &alice_aid,
            &alice_dev,
            1,
            &post_bytes,
            now + 86400,
        )
        .unwrap();
    }

    // --- 4. Bob が列挙・取得し FeedVerifier で検証 ---
    let fetched = {
        let mut conn = NodeClient::connect(&addr).unwrap();
        Client::fetch_post_objects(&mut conn, &alice_aid).unwrap()
    };
    assert_eq!(fetched.len(), 1);
    let (key, _ver, obj_bytes) = &fetched[0];
    // キーは account ‖ device ‖ seq の構造。
    assert_eq!(key, &social::post_key(&alice_aid, &alice_dev, 1));
    let obj: SignedObject<kamelio_core::objects::PublicPost> =
        SignedObject::decode_envelope(obj_bytes).unwrap();

    let mut verifier = FeedVerifier::new();
    verifier.update_device_list(alice.account().initial_device_list(now, 14 * 24 * 3600));
    let verdict = verifier.verify(
        &obj,
        &alice.account().device().verifying_key(),
        now + 30,
    );
    assert!(
        matches!(verdict, PostVerdict::Valid),
        "post should verify: {verdict:?}"
    );
    assert_eq!(obj.payload.content, "最初の公開投稿");

    // --- 5. 巻き戻し防止:同じ版のプロフィール再公開はノードに拒否される ---
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        let result = alice.publish_profile(&mut conn, "Alice2", "書き換え", 1, now, now + 86400);
        assert!(result.is_err(), "same-version replacement must be rejected");
        // 版を上げれば受理される。
        alice
            .publish_profile(&mut conn, "Alice2", "更新プロフィール", 2, now, now + 86400)
            .unwrap();
        let prof = Client::fetch_profile(
            &mut conn,
            &alice_aid,
            &alice.account().root().verifying_key(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(prof.0, 2);
        assert_eq!(prof.1, "Alice2");
    }

    // --- 6. なりすまし防止:Bob の鍵で署名した Alice 名義プロフィールは検証失敗 ---
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        // Bob の鍵で偽プロフィールを直接 put(攻撃者の真似)。
        use kamelio_core::objects::Profile;
        let fake = Profile {
            account: alice_aid,
            version: 99,
            created_at: now,
            display_name: "偽Alice".into(),
            bio: String::new(),
            avatar_ref: None,
            destinations: Vec::new(),
        };
        let signed = SignedObject::sign(fake, bob.account().root().signing_key()).unwrap();
        let bytes = signed.encode_envelope().unwrap();
        conn.put_object(kinds::PROFILE, &alice_aid, 99, &bytes, now + 86400)
            .unwrap();
        // 取得側は Alice のルート鍵で検証するので失敗する。
        let result = Client::fetch_profile(
            &mut conn,
            &alice_aid,
            &alice.account().root().verifying_key(),
        );
        assert!(result.is_err(), "forged profile must fail verification");
    }
}

/// §17 のクライアント側巻き戻しゲートを実ノードで検証する。
///
/// ノード側の版管理は最善努力でしかない: 期限切れで掃除されると
/// 版の床を忘れ、古い版の再公開を受理してしまう。
/// クライアントが (kind, key) ごとに受理済み版を記録していれば、
/// この巻き戻しを検出できる。
#[test]
fn client_version_gate_detects_rollback_after_node_forgets() {
    let addr = start_server();
    let now = now_secs();

    let alice_account = Account::create(now).unwrap();
    let alice = Client::new(alice_account.account, 10, 10);
    let bob_account = Account::create(now).unwrap();
    let mut bob = Client::new(bob_account.account, 10, 10);
    let alice_aid = alice.account().account_id();
    let alice_root_vk = alice.account().root().verifying_key();

    // v2 のプロフィールをすぐ切れる期限で公開。時刻は公開の直前に読む(鍵の生成に時間が
    // かかると、先に読んだ時刻 + 1 秒が公開の時点で過ぎていて ObjectExpired になる)。
    let short_until = now_secs() + 2;
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        alice
            .publish_profile(&mut conn, "Alice", "v2 bio", 2, now, short_until)
            .unwrap();
    }
    // Bob が gated 取得 → v2 を受理し、ゲートに記録。
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        let prof = bob
            .fetch_profile_gated(&mut conn, &alice_aid, &alice_root_vk)
            .unwrap()
            .expect("profile v2");
        assert_eq!(prof.0, 2);
    }
    // kind の独立性: 同じアカウントの端末リストが v1 でも誤検出しない。
    // (アカウント単位の単一カウンタだと v2 からの巻き戻しに見えてしまう)
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        alice
            .publish_device_list(&mut conn, 1, now, 86400, now + 86400)
            .unwrap();
        let dl = bob.fetch_device_list_gated(&mut conn, &alice_aid, &alice_root_vk);
        assert!(
            dl.ok().flatten().is_some(),
            "device list v1 must be accepted independently of profile v2"
        );
    }

    // 期限切れを待ち、ノードの掃除を起動してから古い版を再公開する。
    while now_secs() < short_until {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        // 期限切れの掃除を起動(get は期限切れを除去して NotFound)。
        let gone = conn.get_object(kinds::PROFILE, &alice_aid).unwrap();
        assert!(gone.is_none(), "expired object must be gone");
        // ノードは版の床を忘れたので、古い v1 の再公開を受理してしまう。
        alice
            .publish_profile(&mut conn, "Alice", "v1 bio", 1, now + 2, now + 86400)
            .unwrap();
    }

    // ゲートなしの素の取得は v1 をそのまま受理する(対照)。
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        let prof = Client::fetch_profile(&mut conn, &alice_aid, &alice_root_vk)
            .unwrap()
            .expect("ungated fetch accepts the rollback");
        assert_eq!(prof.0, 1, "node now serves the rolled-back v1");
    }
    // ゲートつき取得は巻き戻しを拒否する。これが §17 のクライアント側防御。
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        let result = bob.fetch_profile_gated(&mut conn, &alice_aid, &alice_root_vk);
        assert!(
            result.is_err(),
            "client gate must reject rollback to v1 after accepting v2"
        );
    }
}

#[test]
fn discovery_by_account_id_only() {
    // 初回コンタクト: Bob が知っているのは Alice のアカウント ID(32 バイト)だけ。
    // ルート検証鍵は専用の種別で公開され、key_id 照合で真正性が確かめられる。
    let addr = start_server();
    let now = now_secs();
    let alice = Client::new(Account::create(now).unwrap().account, 2, 2);
    let mut bob = Client::new(Account::create(now).unwrap().account, 2, 2);
    let mut conn = NodeClient::connect(&addr).unwrap();
    alice
        .publish_profile(&mut conn, "アリス", "こんにちは", 1, now, now + 86_400)
        .unwrap();
    alice
        .publish_device_list(&mut conn, 1, now, 14 * 86_400, now + 86_400)
        .unwrap();
    alice.publish_root_key(&mut conn, now, now + 86_400).unwrap();
    let aid = alice.account().account_id();

    let (ver, name, _bio, rvk) = bob.fetch_profile_by_account(&mut conn, &aid).unwrap().unwrap();
    assert_eq!((ver, name.as_str()), (1, "アリス"));
    assert_eq!(rvk.key_id(), aid);
    let (list, rvk2) = bob.fetch_device_list_by_account(&mut conn, &aid).unwrap().unwrap();
    assert_eq!(rvk2.key_id(), aid);
    assert_eq!(list.devices.len(), 1);
    // 既存のエンベロープ形式は変わらない(鍵指定の従来 API でも検証できる)。
    assert!(Client::fetch_device_list(&mut conn, &aid, &rvk).unwrap().is_some());

    // 攻撃 1: Mallory が他人(Alice・未公開の被害者)のルート鍵の枠に自分の鍵や
    // ごみを置こうとしても、ノードが自己証明(key = SHA-256(鍵))を検査して拒否する。
    let mallory = Account::create(now).unwrap().account;
    let vid = Account::create(now).unwrap().account.account_id();
    let mvk = mallory.root().verifying_key().to_bytes();
    assert!(conn.put_object(kinds::ROOT_KEY, &vid, u64::MAX, &mvk, now + 3600).is_err());
    assert!(conn.put_object(kinds::ROOT_KEY, &aid, u64::MAX, &mvk, now + 3600).is_err());
    // Alice の発見は影響を受けない。
    assert!(bob.fetch_device_list_by_account(&mut conn, &aid).unwrap().is_some());

    // 攻撃 2: 被害者の端末リスト枠に Mallory の鍵で署名した偽物を置いても、
    // 被害者のルート鍵が無いので発見は「見つからない」で終わる(偽物は受理しない)。
    let mut forged = mallory.initial_device_list(now, 14 * 86_400);
    forged.account = vid;
    let signed = SignedObject::sign(forged, mallory.root().signing_key()).unwrap();
    conn.put_object(kinds::DEVICE_LIST, &vid, 1, &signed.encode_envelope().unwrap(), now + 3600)
        .unwrap();
    let mut carol = Client::new(Account::create(now).unwrap().account, 1, 1);
    assert!(carol.fetch_device_list_by_account(&mut conn, &vid).unwrap().is_none());

    // 再公開は冪等(同一秒・何度呼んでも失敗しない)で、期限を延長する。
    alice.publish_root_key(&mut conn, now, now + 86_400).unwrap();
    alice.publish_root_key(&mut conn, now, now + 2 * 86_400).unwrap();

    // 攻撃 3: Mallory が Alice の正しい鍵を最大の版・短い期限で置き直しても、
    // Alice の再公開は版で締め出されずに成功する(期限が短くならないこと・
    // 延長されることは kamelio-delivery の put_immutable のテストで時刻を注入して検証)。
    let avk = alice.account().root().verifying_key().to_bytes();
    conn.put_object(kinds::ROOT_KEY, &aid, u64::MAX, &avk, now + 5).unwrap();
    alice.publish_root_key(&mut conn, now, now + 3 * 86_400).unwrap();
    assert!(conn.get_object(kinds::ROOT_KEY, &aid).unwrap().is_some());
}

/// 配送先つきプロフィールを使った DM 往復(ホストエンジンと同じ経路)。
///
/// 1. Alice が配送先(ノード+メールボックス)入りのプロフィールを公開
/// 2. Bob がアカウント ID だけで発見(ルート鍵→端末リスト→プロフィール)
/// 3. Bob が公開配送先へ預け入れ、Alice が取得して復号できること
#[test]
fn dm_over_published_destinations() {
    use kamelio_core::objects::Destination;

    let addr = start_server();
    let now = now_secs();

    let alice_account = Account::create(now).unwrap();
    let bob_account = Account::create(now).unwrap();
    let mut alice = Client::new(alice_account.account, 10, 10);
    let mut bob = Client::new(bob_account.account, 10, 10);

    // Alice: メールボックス登録 → 配送先つきプロフィール + ルート鍵 + 端末リスト + バンドルを公開。
    let alice_mbox = setup_mailbox(&alice, &addr);
    let alice_aid = alice.account().account_id();
    let alice_dev = alice.account().device().device_id();
    {
        let mut conn = NodeClient::connect(&addr).unwrap();
        alice.publish_root_key(&mut conn, now, now + 86400).unwrap();
        alice
            .publish_device_list(&mut conn, 1, now, 14 * 86400, now + 86400)
            .unwrap();
        let dests = vec![Destination {
            node_id: addr.as_bytes().to_vec(),
            mailbox_id: alice_mbox.clone(),
            device_id: alice_dev,
        }];
        alice
            .publish_profile_with_destinations(&mut conn, "Alice", "dm test", dests, 1, now, now + 86400)
            .unwrap();
        alice.publish_bundle(&mut conn, 1, now, now + 86400).unwrap();
    }

    // Bob: アカウント ID だけで発見して暗号化、公開配送先へ預け入れ。
    let blob = {
        let mut conn = NodeClient::connect(&addr).unwrap();
        let (list, root_vk) = bob
            .fetch_device_list_by_account(&mut conn, &alice_aid)
            .unwrap()
            .expect("device list");
        let profile = Client::fetch_profile_full(&mut conn, &alice_aid, &root_vk)
            .unwrap()
            .expect("profile");

        // 配送先がラウンドトリップしていること。
        assert_eq!(profile.destinations.len(), 1);
        assert_eq!(profile.destinations[0].mailbox_id, alice_mbox);
        assert_eq!(profile.destinations[0].device_id, alice_dev);

        let entry = &list.devices[0];
        let vk = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&entry.verify_key).unwrap();
        let bundle = Client::fetch_bundle(&mut conn, &alice_aid, &entry.device_id, &vk, now)
            .unwrap()
            .expect("bundle");
        let peer = PeerDevice {
            account: alice_aid,
            device_id: entry.device_id,
            ikx_public: kamelio_crypto::x25519::X25519PublicKey::from_bytes(entry.ikx_public),
            bundle,
        };
        let blob = bob.send_text(&peer, "配送先経由のメッセージ", now).unwrap();

        // 公開配送先すべてへ預け入れ(ホストと同じ)。
        for d in &profile.destinations {
            let node_addr = String::from_utf8_lossy(&d.node_id).to_string();
            let mut dep = NodeClient::connect(&node_addr).unwrap();
            dep.deposit(&d.mailbox_id, &blob, now + 86400).unwrap();
        }
        blob
    };

    // Alice: 取得して復号。本文が一致すること。
    let blobs = fetch_and_ack(&alice, &addr, &alice_mbox);
    assert_eq!(blobs.len(), 1);
    assert_eq!(blobs[0], blob);
    let events = alice.receive(&blobs[0], now).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].message.content.body, "配送先経由のメッセージ");
    assert!(!events[0].message.duplicate);
}
