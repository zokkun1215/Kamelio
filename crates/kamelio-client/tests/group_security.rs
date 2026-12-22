//! グループ制御メッセージのセキュリティ回帰テスト。
//!
//! handle_group_control の検証強化(送信者=チャネル相手の一致、
//! 作成者鍵のチャネル束縛、メンバー配布による権威混同の防止)を
//! 攻撃シナリオで証明する。

use kamelio_client::group::GroupEvent;
use kamelio_client::Client;
use kamelio_core::account::Account;
use kamelio_group::{DistributionMessage, GroupSession, MemberEntry};

fn fresh_client() -> Client {
    let account = Account::create(1000).unwrap().account;
    Client::new(account, 5, 5)
}

fn entry_of(a: &Account) -> MemberEntry {
    MemberEntry {
        account: a.account_id(),
        device: a.device().device_id(),
        device_vk: a.device().verifying_key().to_bytes(),
    }
}

fn client_entry(c: &Client) -> MemberEntry {
    MemberEntry {
        account: c.account().account_id(),
        device: c.account().device().device_id(),
        device_vk: c.account().device().verifying_key().to_bytes(),
    }
}

/// creator が target を含む名簿の招待配布を正規に作る。
fn make_invitation(creator: &Account, target: &MemberEntry) -> (Vec<u8>, [u8; 32]) {
    let mut gs = GroupSession::create(
        creator.account_id(),
        creator.device().device_id(),
        &creator.device().verifying_key().to_bytes(),
    );
    gs.add_member(target.clone()).unwrap();
    let gid = gs.group_id;
    let signed = gs
        .distribution_for_self()
        .encode_signed(creator.device().signing_key())
        .unwrap();
    (signed.to_vec(), gid)
}

#[test]
fn honest_invitation_accepted() {
    // 対照群: 正規の招待は受理される。
    let alice = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();
    let (signed, gid) = make_invitation(&alice, &client_entry(&bob));
    let ev = bob.handle_group_control(
        &signed,
        &alice.account_id(),
        &alice.device().verifying_key(),
    );
    assert!(
        matches!(ev, GroupEvent::Invited { group_id, .. } if group_id == gid),
        "honest invitation must be accepted: {ev:?}"
    );
}

#[test]
fn invitation_claiming_foreign_sender_rejected() {
    // 攻撃: Eve が自分の鍵で署名しつつ sender には Alice を名乗る。
    // チャネル相手(Eve)と自称 sender(Alice)が一致しないため拒否。
    // これがないと Bob は Alice が作ったグループだと信じて参加する。
    let alice = Account::create(1000).unwrap().account;
    let eve = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();

    let mut evil_gs = GroupSession::create(
        eve.account_id(),
        eve.device().device_id(),
        &eve.device().verifying_key().to_bytes(),
    );
    evil_gs.add_member(client_entry(&bob)).unwrap();
    let gid = evil_gs.group_id;
    let mut dist = evil_gs.distribution_for_self();
    // sender を Alice に書き換え、名簿の先頭も Alice に見せかける。
    dist.sender = alice.account_id();
    dist.sender_device = alice.device().device_id();
    dist.roster[0] = entry_of(&alice);
    let forged = dist.encode_signed(eve.device().signing_key()).unwrap();

    let ev = bob.handle_group_control(&forged, &eve.account_id(), &eve.device().verifying_key());
    assert!(
        !matches!(ev, GroupEvent::Invited { .. }),
        "foreign-sender invitation must NOT be accepted: {ev:?}"
    );
    assert!(
        matches!(&ev, GroupEvent::Error { reason, .. } if reason.contains("mismatch")),
        "expected sender/channel mismatch, got: {ev:?}"
    );
    assert!(
        bob.group_members(&gid).is_empty(),
        "no group state must be installed"
    );
}

#[test]
fn invitation_with_unbound_creator_key_rejected() {
    // 攻撃: Eve は正直に sender=Eve を名乗るが、名簿上の自分のエントリの
    // 鍵を Alice のものにすり替える。署名自体は Eve の本物の鍵で有効。
    // 名簿の作成者鍵がチャネル相手の鍵と一致しないため拒否。
    // これがないと以降の配布検証がすり替え鍵で行われ、Eve は
    // 「Alice の鍵」の名のもとに自分の鍵で更新を出し続けられる。
    let alice = Account::create(1000).unwrap().account;
    let eve = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();

    let mut evil_gs = GroupSession::create(
        eve.account_id(),
        eve.device().device_id(),
        &eve.device().verifying_key().to_bytes(),
    );
    evil_gs.add_member(client_entry(&bob)).unwrap();
    let gid = evil_gs.group_id;
    let mut dist: DistributionMessage = evil_gs.distribution_for_self();
    // 名簿の Eve エントリの検証鍵を Alice のものにすり替える。
    dist.roster[0].device_vk = alice.device().verifying_key().to_bytes();
    let forged = dist.encode_signed(eve.device().signing_key()).unwrap();

    let ev = bob.handle_group_control(&forged, &eve.account_id(), &eve.device().verifying_key());
    assert!(
        !matches!(ev, GroupEvent::Invited { .. }),
        "unbound-creator invitation must NOT be accepted: {ev:?}"
    );
    // 名簿の端末束縛(device_id = 鍵由来)で、チャネル鍵束縛より手前で拒否される。
    assert!(
        matches!(&ev, GroupEvent::Error { .. }),
        "expected creator key binding failure, got: {ev:?}"
    );
    assert!(bob.group_members(&gid).is_empty());
}

#[test]
fn member_seed_distribution_cannot_poison_join() {
    // 攻撃/順序逆転: メンバー(非作成者)のシード配布が招待より先に届く。
    // 非作成者の配布は名簿を載せないため、これで join して
    // メンバーを作成者と誤認することはできない。
    let alice = Account::create(1000).unwrap().account;
    let carol = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();

    // 正規の流れでグループを作り、carol を参加させる。
    let mut alice_gs = GroupSession::create(
        alice.account_id(),
        alice.device().device_id(),
        &alice.device().verifying_key().to_bytes(),
    );
    alice_gs.add_member(entry_of(&carol)).unwrap();
    alice_gs.add_member(client_entry(&bob)).unwrap();
    let gid = alice_gs.group_id;
    let invite = alice_gs.distribution_for_self();
    let carol_gs = GroupSession::join(&invite, carol.account_id(), carol.device().device_id())
        .unwrap();

    // carol(非作成者)のシード配布が bob に先着したとする。
    let carol_dist = carol_gs.distribution_for_self();
    assert!(
        carol_dist.roster.is_empty(),
        "member distribution must not carry a roster"
    );
    let signed = carol_dist
        .encode_signed(carol.device().signing_key())
        .unwrap();
    let ev = bob.handle_group_control(&signed, &carol.account_id(), &carol.device().verifying_key());
    assert!(
        !matches!(ev, GroupEvent::Invited { .. }),
        "member distribution must NOT establish a join: {ev:?}"
    );
    // bob はグループを持たないまま(権威の混同は起きない)。
    assert!(bob.group_members(&gid).is_empty());
}

#[test]
fn invitation_over_wrong_channel_rejected() {
    // 対照: 正規の招待でも、チャネル相手と違う者として処理すれば拒否される。
    // (Alice 名義の配布が Eve のチャネルから届くことはありえない)
    let alice = Account::create(1000).unwrap().account;
    let eve = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();
    let (signed, gid) = make_invitation(&alice, &client_entry(&bob));
    let ev = bob.handle_group_control(&signed, &eve.account_id(), &eve.device().verifying_key());
    assert!(
        !matches!(ev, GroupEvent::Invited { .. }),
        "invitation over wrong channel must be rejected: {ev:?}"
    );
    assert!(bob.group_members(&gid).is_empty());
}

/// 実セッション上で招待フローが自動解決だけで完結することの検証。
/// レスポンダ側は KIKA で検証済みの鍵束縛から送信者を内部解決し、
/// アプリケーションがヒントを渡す必要がない。
#[test]
fn invitation_auto_resolved_via_session_binding() {
    use kamelio_client::PeerDevice;
    let mut alice_c = fresh_client();
    let mut bob = fresh_client();
    let bob_peer = PeerDevice {
        account: bob.account().account_id(),
        device_id: bob.account().device().device_id(),
        ikx_public: bob.account().device().ikx_secret().public_key(),
        bundle: bob.issue_bundle(1, 1000, 99999).unwrap(),
    };
    // Alice -> Bob: セッション確立(Bob はレスポンダ)。
    let blob = alice_c.send_text(&bob_peer, "hi", 1500).unwrap();
    let events = bob.receive(&blob, 1501).unwrap();
    let peer_key = events[0].peer_key;
    // 端末リスト検証後という位置づけでアカウントを関連付ける。
    let alice_account = alice_c.account().account_id();
    bob.associate_session_account(peer_key, alice_account);

    // 招待配布を作成(Alice は自分のアカウントで)。
    let (signed, gid) = make_invitation(alice_c.account(), &client_entry(&bob));

    // ヒントなしで内部解決により受理されること。
    let ev = bob.handle_group_control_for_session(&peer_key, &signed);
    assert!(
        matches!(ev, GroupEvent::Invited { group_id, .. } if group_id == gid),
        "auto-resolved invitation must be accepted: {ev:?}"
    );
}

#[test]
fn unassociated_invitation_is_processed_with_channel_binding() {
    // アカウント未関連付けのセッション(返信前の相手)でも招待は処理される。
    // 署名検証と作成者鍵の束縛は KIKA で認証済みのチャネル鍵に対して行うため
    // 確かさは変わらず、関連付けはチャネル相手のアカウントとの一致を確かめる
    // だけだった。名乗ったアカウントの真正はアプリ側が端末リストで照合する。
    use kamelio_client::PeerDevice;
    let mut alice_c = fresh_client();
    let mut bob = fresh_client();
    let bob_peer = PeerDevice {
        account: bob.account().account_id(),
        device_id: bob.account().device().device_id(),
        ikx_public: bob.account().device().ikx_secret().public_key(),
        bundle: bob.issue_bundle(1, 1000, 99999).unwrap(),
    };
    let blob = alice_c.send_text(&bob_peer, "hi", 1500).unwrap();
    let events = bob.receive(&blob, 1501).unwrap();
    let peer_key = events[0].peer_key;
    // associate しない。
    let alice_account = alice_c.account().account_id();
    let (signed, gid) = make_invitation(alice_c.account(), &client_entry(&bob));
    let ev = bob.handle_group_control_for_session(&peer_key, &signed);
    assert!(
        matches!(ev, GroupEvent::Invited { group_id, inviter } if group_id == gid && inviter == alice_account),
        "unassociated invitation must be processed with inviter surfaced: {ev:?}"
    );
}

#[test]
fn unassociated_forged_invitation_still_fails_closed() {
    // 未関連付けでも、チャネル鍵と異なる鍵で署名した配布(成り済まし)は拒否する。
    // チャネルは Alice なのに、配布は Mallory の鍵で署名されている場合。
    use kamelio_client::PeerDevice;
    let mut alice_c = fresh_client();
    let mut bob = fresh_client();
    let mallory = Account::create(1000).unwrap().account;
    let bob_peer = PeerDevice {
        account: bob.account().account_id(),
        device_id: bob.account().device().device_id(),
        ikx_public: bob.account().device().ikx_secret().public_key(),
        bundle: bob.issue_bundle(1, 1000, 99999).unwrap(),
    };
    let blob = alice_c.send_text(&bob_peer, "hi", 1500).unwrap();
    let events = bob.receive(&blob, 1501).unwrap();
    let peer_key = events[0].peer_key;
    // Mallory が作った配布(Mallory の鍵で署名)を、Alice とのチャネルに流す。
    let (signed, _gid) = make_invitation(&mallory, &client_entry(&bob));
    let ev = bob.handle_group_control_for_session(&peer_key, &signed);
    assert!(
        matches!(ev, GroupEvent::Error { .. }),
        "forgery must fail closed even without association: {ev:?}"
    );
    // Bob のグループ状態はできていない。
    assert!(bob.group_ids().is_empty());
}

#[test]
fn delayed_pre_removal_invitation_does_not_rejoin() {
    // 追放後に、追放前の招待(古いエポック)が遅れて届いても再参加しない。
    let alice = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();
    let mut gs = GroupSession::create(
        alice.account_id(),
        alice.device().device_id(),
        &alice.device().verifying_key().to_bytes(),
    );
    gs.add_member(client_entry(&bob)).unwrap();
    let invite = gs
        .distribution_for_self()
        .encode_signed(alice.device().signing_key())
        .unwrap()
        .to_vec();
    let gid = gs.group_id;
    let vk = alice.device().verifying_key();
    assert!(matches!(
        bob.handle_group_control(&invite, &alice.account_id(), &vk),
        GroupEvent::Invited { .. }
    ));
    gs.remove_member(&bob.account().account_id(), &bob.account().device().device_id())
        .unwrap();
    let removal = gs
        .roster_update_distribution()
        .encode_signed(alice.device().signing_key())
        .unwrap()
        .to_vec();
    assert!(matches!(
        bob.handle_group_control(&removal, &alice.account_id(), &vk),
        GroupEvent::Removed { .. }
    ));
    // 遅延した古い招待の再送。
    let ev = bob.handle_group_control(&invite, &alice.account_id(), &vk);
    assert!(matches!(ev, GroupEvent::Error { .. }), "{ev:?}");
    assert!(bob.group_members(&gid).is_empty());
    // leave_group 後も同様。
    let (inv2, gid2) = make_invitation(&alice, &client_entry(&bob));
    bob.handle_group_control(&inv2, &alice.account_id(), &vk);
    assert!(bob.leave_group(&gid2));
    assert!(matches!(
        bob.handle_group_control(&inv2, &alice.account_id(), &vk),
        GroupEvent::Error { .. }
    ));
}

#[test]
fn left_group_is_not_rejoined_even_with_higher_epoch() {
    // 抜けたグループへは、作成者がエポックを進めて再招待しても自動参加しない。
    let alice = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();
    let vk = alice.device().verifying_key();
    let mut gs = GroupSession::create(
        alice.account_id(),
        alice.device().device_id(),
        &alice.device().verifying_key().to_bytes(),
    );
    gs.add_member(client_entry(&bob)).unwrap();
    let inv = gs.distribution_for_self().encode_signed(alice.device().signing_key()).unwrap().to_vec();
    let gid = gs.group_id;
    bob.handle_group_control(&inv, &alice.account_id(), &vk);
    assert!(bob.leave_group(&gid));
    // エポックを進めた再招待。
    let filler = Account::create(1000).unwrap().account;
    gs.add_member(entry_of(&filler)).unwrap();
    let inv2 = gs.distribution_for_self().encode_signed(alice.device().signing_key()).unwrap().to_vec();
    assert!(matches!(
        bob.handle_group_control(&inv2, &alice.account_id(), &vk),
        GroupEvent::Error { .. }
    ));
    // 利用者が明示的に同意すれば再参加できる。
    assert!(bob.forget_group_tombstone(&gid));
    assert!(matches!(
        bob.handle_group_control(&inv2, &alice.account_id(), &vk),
        GroupEvent::Invited { .. }
    ));
}

#[test]
fn one_creator_cannot_fill_all_group_slots() {
    let alice = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();
    let vk = alice.device().verifying_key();
    let mut joined = 0;
    for _ in 0..(Client::MAX_GROUPS_PER_CREATOR + 3) {
        let (inv, _) = make_invitation(&alice, &client_entry(&bob));
        if let GroupEvent::Invited { .. } = bob.handle_group_control(&inv, &alice.account_id(), &vk) {
            joined += 1;
        }
    }
    assert_eq!(joined, Client::MAX_GROUPS_PER_CREATOR);
}

#[test]
fn non_member_device_cannot_hijack_existing_group() {
    let alice = Account::create(1000).unwrap().account;
    let eve = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();
    let (inv, gid) = make_invitation(&alice, &client_entry(&bob));
    assert!(matches!(
        bob.handle_group_control(&inv, &alice.account_id(), &alice.device().verifying_key()),
        GroupEvent::Invited { .. }
    ));

    // 名簿外の第三者(eve)が既存 gid に対して roster_only 配布を送っても
    // チャネル鍵へフォールバックせず拒否される。
    let mut forged = DistributionMessage {
        group_id: gid,
        epoch: 1,
        sender: eve.account_id(),
        sender_device: eve.device().device_id(),
        seed: zeroize::Zeroizing::new([0u8; 32]),
        roster_only: true,
        roster: vec![entry_of(&eve), client_entry(&bob)],
    };
    let signed = forged.encode_signed(eve.device().signing_key()).unwrap();
    assert!(matches!(
        bob.handle_group_control(&signed, &eve.account_id(), &eve.device().verifying_key()),
        GroupEvent::Error { .. }
    ));

    // 作成者アカウントに属する名簿外の別端末を装っても拒否される。
    let rogue_dev = kamelio_core::keys::DeviceKeys::generate(1000);
    forged.sender = alice.account_id();
    forged.sender_device = rogue_dev.device_id();
    forged.epoch = 2;
    forged.roster = vec![
        MemberEntry {
            account: alice.account_id(),
            device: rogue_dev.device_id(),
            device_vk: rogue_dev.verifying_key().to_bytes(),
        },
        client_entry(&bob),
    ];
    let signed_rogue = forged.encode_signed(rogue_dev.signing_key()).unwrap();
    assert!(matches!(
        bob.handle_group_control(&signed_rogue, &alice.account_id(), &rogue_dev.verifying_key()),
        GroupEvent::Error { .. }
    ));
}

#[test]
fn removed_tombstone_flood_cannot_evict_left_group() {
    let honest = Account::create(1000).unwrap().account;
    let attacker = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();

    // 1. honest のグループに参加して明示的に退出する。
    let (inv_h, gid_h) = make_invitation(&honest, &client_entry(&bob));
    bob.handle_group_control(&inv_h, &honest.account_id(), &honest.device().verifying_key());
    assert!(bob.leave_group(&gid_h));

    // 2. attacker が使い捨てグループの招待→即追放を上限超え回数繰り返す。
    let att_vk = attacker.device().verifying_key();
    for _ in 0..(Client::MAX_REMOVED_TOMBSTONES_PER_CREATOR + 20) {
        let mut gs = GroupSession::create(
            attacker.account_id(),
            attacker.device().device_id(),
            &att_vk.to_bytes(),
        );
        gs.add_member(client_entry(&bob)).unwrap();
        let inv = gs.distribution_for_self().encode_signed(attacker.device().signing_key()).unwrap();
        bob.handle_group_control(&inv, &attacker.account_id(), &att_vk);
        gs.remove_member(&bob.account().account_id(), &bob.account().device().device_id()).unwrap();
        let rem = gs.roster_update_distribution().encode_signed(attacker.device().signing_key()).unwrap();
        assert!(matches!(
            bob.handle_group_control(&rem, &attacker.account_id(), &att_vk),
            GroupEvent::Removed { .. }
        ));
    }

    // 3. 明示的退出済みの gid_h は依然として再招待を拒否する。
    assert!(matches!(
        bob.handle_group_control(&inv_h, &honest.account_id(), &honest.device().verifying_key()),
        GroupEvent::Error { .. }
    ));
}

#[test]
fn unassociated_invites_cannot_exhaust_regular_slots_or_spoof_creator_quota() {
    use kamelio_client::PeerDevice;
    let mut alice = fresh_client();
    let bob_acc = Account::create(1000).unwrap().account;
    let mut bob = Client::new(bob_acc, 20, 20);
    let bob_peer_of = |bob: &Client| PeerDevice {
        account: bob.account().account_id(),
        device_id: bob.account().device().device_id(),
        ikx_public: bob.account().device().ikx_secret().public_key(),
        bundle: bob.issue_bundle(1, 1000, 99999).unwrap(),
    };

    // 1. 見知らぬ攻撃者 1 人が Alice の AccountId を詐称して大量招待を送っても
    //    MAX_UNASSOCIATED_GROUPS_PER_VK 件で止まる。
    let mut eve = fresh_client();
    let blob = eve.send_text(&bob_peer_of(&bob), "hi", 1500).unwrap();
    let eve_peer_key = bob.receive(&blob, 1501).unwrap()[0].peer_key;
    let mut eve_accepted = 0;
    let mut eve_gids = Vec::new();
    for _ in 0..(Client::MAX_UNASSOCIATED_GROUPS_PER_VK + 3) {
        let mut gs = GroupSession::create(
            alice.account().account_id(),
            eve.account().device().device_id(),
            &eve.account().device().verifying_key().to_bytes(),
        );
        gs.add_member(client_entry(&bob)).unwrap();
        let inv = gs
            .distribution_for_self()
            .encode_signed(eve.account().device().signing_key())
            .unwrap();
        if let GroupEvent::Invited { group_id, .. } =
            bob.handle_group_control_for_session(&eve_peer_key, &inv)
        {
            eve_accepted += 1;
            eve_gids.push(group_id);
        }
    }
    assert_eq!(eve_accepted, Client::MAX_UNASSOCIATED_GROUPS_PER_VK);

    // 2. 別の見知らぬ攻撃者複数が未関連付け枠をすべて埋めても、
    //    MAX_UNASSOCIATED_GROUPS 以上は増えない。
    let mut total_unassoc = eve_accepted;
    for _ in 0..Client::MAX_UNASSOCIATED_GROUPS {
        let mut stranger = fresh_client();
        let b = stranger.send_text(&bob_peer_of(&bob), "hi", 1500).unwrap();
        let pk = bob.receive(&b, 1501).unwrap()[0].peer_key;
        for _ in 0..Client::MAX_UNASSOCIATED_GROUPS_PER_VK {
            let (inv, _) = make_invitation(stranger.account(), &client_entry(&bob));
            if matches!(
                bob.handle_group_control_for_session(&pk, &inv),
                GroupEvent::Invited { .. }
            ) {
                total_unassoc += 1;
            }
        }
    }
    assert_eq!(total_unassoc, Client::MAX_UNASSOCIATED_GROUPS);

    // 3. 未関連付け枠が満杯かつ Alice 名義の偽招待がある状態でも、
    //    本物の関連付け済み Alice からの招待は通常枠(MAX_GROUPS_PER_CREATOR)まで通る。
    let alice_blob = alice.send_text(&bob_peer_of(&bob), "hello", 1502).unwrap();
    let alice_pk = bob.receive(&alice_blob, 1503).unwrap()[0].peer_key;
    bob.associate_session_account(alice_pk, alice.account().account_id());
    let mut alice_joined = 0;
    for _ in 0..Client::MAX_GROUPS_PER_CREATOR {
        let (inv, _) = make_invitation(alice.account(), &client_entry(&bob));
        if matches!(
            bob.handle_group_control_for_session(&alice_pk, &inv),
            GroupEvent::Invited { .. }
        ) {
            alice_joined += 1;
        }
    }
    assert_eq!(alice_joined, Client::MAX_GROUPS_PER_CREATOR);

    // 4. 未関連付け招待を辞退(leave_group)すると未関連付け枠が解放される。
    assert!(bob.leave_group(&eve_gids[0]));
    let (inv_new, _) = make_invitation(eve.account(), &client_entry(&bob));
    assert!(matches!(
        bob.handle_group_control_for_session(&eve_peer_key, &inv_new),
        GroupEvent::Invited { .. }
    ));
}

/// チェーンシードの配布だけを受理した場合を名簿更新(RosterUpdated)と区別する。
/// 混同すると受信側が自分のシード配布を最初からやり直し、配布の再送が止まらなくなる。
#[test]
fn member_seed_distribution_emits_seed_installed_not_roster_updated() {
    let alice = Account::create(1000).unwrap().account;
    let carol = Account::create(1000).unwrap().account;
    let mut bob = fresh_client();
    let mut alice_gs = GroupSession::create(
        alice.account_id(),
        alice.device().device_id(),
        &alice.device().verifying_key().to_bytes(),
    );
    alice_gs.add_member(client_entry(&bob)).unwrap();
    let gid = alice_gs.group_id;
    let invite = alice_gs
        .distribution_for_self()
        .encode_signed(alice.device().signing_key())
        .unwrap();
    let ev = bob.handle_group_control(&invite, &alice.account_id(), &alice.device().verifying_key());
    assert!(matches!(ev, GroupEvent::Invited { group_id, .. } if group_id == gid), "{ev:?}");

    // 同じエポックのシード配布(重複配送も含む)は名簿を変えない。
    let seed = alice_gs
        .distribution_for_self()
        .encode_signed(alice.device().signing_key())
        .unwrap();
    let ev = bob.handle_group_control(&seed, &alice.account_id(), &alice.device().verifying_key());
    assert!(
        matches!(ev, GroupEvent::SeedInstalled { group_id, .. } if group_id == gid),
        "seed-only distribution must not be reported as a roster update: {ev:?}"
    );

    // エポックを進める名簿更新だけが RosterUpdated になる。
    alice_gs.add_member(entry_of(&carol)).unwrap();
    let roster = alice_gs
        .roster_update_distribution()
        .encode_signed(alice.device().signing_key())
        .unwrap();
    let ev = bob.handle_group_control(&roster, &alice.account_id(), &alice.device().verifying_key());
    assert!(
        matches!(ev, GroupEvent::RosterUpdated { group_id, .. } if group_id == gid),
        "epoch-advancing roster update must be reported as RosterUpdated: {ev:?}"
    );
}
