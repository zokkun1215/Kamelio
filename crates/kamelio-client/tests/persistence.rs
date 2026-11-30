//! 永続化の統合テスト: グループ状態とフォロー関係が
//! スナップショット往復で生き残ることの証明。

use kamelio_client::group::GroupEvent;
use kamelio_client::{Client, PeerDevice};
use kamelio_core::account::Account;

fn make_client() -> (Client, zeroize::Zeroizing<[u8; 32]>) {
    let entropy = zeroize::Zeroizing::new([7u8; 32]);
    let seeds = kamelio_core::recovery::derive_root_seeds(&entropy).unwrap();
    let device = kamelio_core::keys::DeviceKeys::generate(1000);
    let account = Account::from_parts(&seeds, device, 1000).unwrap().0;
    (Client::new(account, 5, 5), entropy)
}

fn fresh_client() -> (Client, zeroize::Zeroizing<[u8; 32]>) {
    let entropy = zeroize::Zeroizing::new(kamelio_crypto::rng::random_bytes());
    let seeds = kamelio_core::recovery::derive_root_seeds(&entropy).unwrap();
    let device = kamelio_core::keys::DeviceKeys::generate(1000);
    let account = Account::from_parts(&seeds, device, 1000).unwrap().0;
    (Client::new(account, 5, 5), entropy)
}

#[test]
fn group_state_survives_snapshot() {
    let (mut alice, alice_entropy) = fresh_client();
    let (mut bob, _bob_entropy) = fresh_client();

    // Alice がグループを作り Bob を追加。
    let gid = alice.create_group();
    alice
        .group_add_member(&gid, bob.member_entry())
        .unwrap();

    // Bob への配布を送信し、Bob が参加。
    let bob_peer = PeerDevice {
        account: bob.account().account_id(),
        device_id: bob.account().device().device_id(),
        ikx_public: bob.account().device().ikx_secret().public_key(),
        bundle: bob.issue_bundle(1, 1000, 99999).unwrap(),
    };
    let alice_peer = PeerDevice {
        account: alice.account().account_id(),
        device_id: alice.account().device().device_id(),
        ikx_public: alice.account().device().ikx_secret().public_key(),
        bundle: alice.issue_bundle(1, 1000, 99999).unwrap(),
    };
    let blob = alice
        .send_group_distribution(&bob_peer, &gid, false, 1500)
        .unwrap();
    let events = bob.receive(&blob, 1501).unwrap();
    let ctl = events[0].message.content.group_control.clone().unwrap();
    let ev = bob.handle_group_control(&ctl, &alice.account().device().verifying_key());
    assert!(matches!(ev, GroupEvent::Invited { .. }));

    // Alice の状態をスナップショット → 復元。
    let snapshot = alice.export_state(&alice_entropy).unwrap();
    let (mut alice2, _) = Client::import_state(&snapshot).unwrap();

    // 復元後もグループが存在し、暗号化を続けられる。
    let payload = alice2.group_encrypt(&gid, b"after restore").unwrap();

    // Bob は自分のチェーンシードを alice に配布しておく(復号には不要。
    // alice の送信チェーンで bob が復号するだけなら bob 側の配布は不要)。
    let blob2 = alice2
        .send_group_payload(&bob_peer, payload, 1502)
        .unwrap();
    let events = bob.receive(&blob2, 1503).unwrap();
    let pay = events[0].message.content.group_payload.clone().unwrap();
    let ev = bob.handle_group_payload(&pay);
    assert!(
        matches!(&ev, GroupEvent::Message { body, .. } if body == b"after restore"),
        "group message decrypts after snapshot restore: {ev:?}"
    );
    let _ = alice_peer;
}

#[test]
fn follow_list_survives_snapshot() {
    let (mut alice, alice_entropy) = fresh_client();
    let target1 = [1u8; 32];
    let target2 = [2u8; 32];

    alice.follow(target1);
    alice.follow(target2);
    alice
        .follows_mut()
        .check_and_accept(&target1, 3, [9u8; 32])
        .unwrap();

    let snapshot = alice.export_state(&alice_entropy).unwrap();
    let (restored, _) = Client::import_state(&snapshot).unwrap();

    assert!(restored.follows().is_following(&target1));
    assert!(restored.follows().is_following(&target2));
    // 受理済み version も復元され、巻き戻し検査が機能する。
    assert!(
        restored
            .follows()
            .accepted
            .iter()
            .any(|(a, v, _)| *a == target1 && *v == 3),
        "accepted version state restored"
    );
}

#[test]
fn rollback_detection_works_with_restored_state() {
    let (mut alice, alice_entropy) = fresh_client();
    let target = [1u8; 32];
    alice.follow(target);
    alice
        .follows_mut()
        .check_and_accept(&target, 5, [1u8; 32])
        .unwrap();

    let snapshot = alice.export_state(&alice_entropy).unwrap();
    let (mut restored, _) = Client::import_state(&snapshot).unwrap();

    // 復元後の状態で、巻き戻った version は拒否される(§17)。
    assert!(
        restored
            .follows_mut()
            .check_and_accept(&target, 4, [2u8; 32])
            .is_err(),
        "rollback must be rejected after restore"
    );
    // 同じ version で内容が違えば競合として拒否。
    assert!(
        restored
            .follows_mut()
            .check_and_accept(&target, 5, [2u8; 32])
            .is_err(),
        "same-version conflict must be rejected"
    );
    // 正しい更新は受理される。
    assert!(
        restored
            .follows_mut()
            .check_and_accept(&target, 6, [3u8; 32])
            .is_ok()
    );
}
