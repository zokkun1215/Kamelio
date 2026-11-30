//! §22 撤回・自動削除・View-Once の統合テスト。

use kamelio_client::{Client, PeerDevice};
use kamelio_core::account::Account;

fn make_peer_pair(now: u64) -> (Client, Client, PeerDevice, PeerDevice) {
    let a = Account::create(now).unwrap();
    let b = Account::create(now).unwrap();
    let alice = Client::new(a.account, 10, 10);
    let bob = Client::new(b.account, 10, 10);
    let alice_peer = PeerDevice {
        account: alice.account().account_id(),
        device_id: alice.account().device().device_id(),
        ikx_public: alice.account().device().ikx_secret().public_key(),
        bundle: alice.issue_bundle(1, now, now + 86400).unwrap(),
    };
    let bob_peer = PeerDevice {
        account: bob.account().account_id(),
        device_id: bob.account().device().device_id(),
        ikx_public: bob.account().device().ikx_secret().public_key(),
        bundle: bob.issue_bundle(1, now, now + 86400).unwrap(),
    };
    (alice, bob, alice_peer, bob_peer)
}

#[test]
fn revoke_flow_end_to_end() {
    let now = 1_700_000_000;
    let (mut alice, mut bob, _alice_peer, bob_peer) = make_peer_pair(now);

    // 1. 通常メッセージ送信。
    let blob = alice.send_text(&bob_peer, "取り消したいメッセージ", now).unwrap();
    let events = bob.receive(&blob, now + 1).unwrap();
    assert_eq!(events[0].message.content.body, "取り消したいメッセージ");
    let target_id = events[0].message.content.msg_id;

    // 2. 撤回制御メッセージを送信。
    let revoke_blob = alice.revoke_message(&bob_peer, target_id, now + 2).unwrap();
    let events = bob.receive(&revoke_blob, now + 3).unwrap();
    let revoke_content = &events[0].message.content;
    assert!(revoke_content.revoke_envelope.is_some());

    // 3. 受信側で検証:送信者端末鍵で正当な撤回と判定できる。
    let revoked_id = bob
        .verify_revocation(revoke_content, &alice.account().device().verifying_key())
        .expect("valid revocation");
    assert_eq!(revoked_id, target_id);

    // 4. 第三者の鍵では検証失敗(なりすまし撤回の防止)。
    let eve = Account::create(now).unwrap();
    assert!(
        bob.verify_revocation(revoke_content, &eve.account.device().verifying_key())
            .is_none(),
        "forged key must not validate"
    );
}

#[test]
fn disappearing_and_view_once_flags_survive_e2ee() {
    let now = 1_700_000_000;
    let (mut alice, mut bob, _ap, bob_peer) = make_peer_pair(now);

    // 自動削除 1 時間 + View-Once のメッセージ。
    let blob = alice
        .send_message(&bob_peer, "一度だけ読める", now, Some(3600), true)
        .unwrap();
    let events = bob.receive(&blob, now + 1).unwrap();
    let c = &events[0].message.content;
    assert_eq!(c.body, "一度だけ読める");
    assert_eq!(c.expire_after_secs, Some(3600));
    assert!(c.view_once);
}
