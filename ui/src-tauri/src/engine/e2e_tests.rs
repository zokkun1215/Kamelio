// エンジンの結合テスト: 手元で立てたノードに対して、2〜3 台の端末(AppState)で
// 投稿の拡張・添付・通知・DM・グループ・端末リンク・端末の解除を通しで確かめる。
// 公式ノードには接続しない(テストでは公式シードを使わない)。

use super::*;
use crate::AppState;
use zeroize::Zeroizing;

const PASSWORD: &str = "password123";

fn start_node() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    let a = addr.clone();
    std::thread::spawn(move || {
        let server = kamelio_net::server::NodeServer::new(kamelio_delivery::MailboxNode::new());
        let _ = server.serve(&a);
    });
    for _ in 0..200 {
        if NodeClient::connect(&addr).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    addr
}

struct Dev {
    state: AppState,
    dir: std::path::PathBuf,
}

impl Drop for Dev {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn device(name: &str, node: &str) -> Dev {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("kamelio-e2e-{name}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 新しい端末(リンク前)が使うノード。
    std::fs::write(dir.join("seeds.txt"), format!("{node}\n")).unwrap();
    let state = AppState::new(dir.clone(), dir.join("kamelio-vault.bin"), None);
    Dev { state, dir }
}

fn create_account(d: &Dev, node: &str, name: &str) -> String {
    let na = kamelio_core::account::Account::create(now()).unwrap();
    let entropy = na.recovery_phrase.to_entropy().unwrap();
    let client = Client::new(na.account, 5, 5);
    let mut ad = AppData::new();
    ad.nodes = vec![node.to_string()];
    crate::install_new_account(
        &d.state,
        client,
        entropy,
        Zeroizing::new(PASSWORD.into()),
        ad,
    )
    .unwrap();
    publish_identity_core(
        &d.state,
        Some(ProfileInput {
            name: name.into(),
            bio: format!("{name} の自己紹介"),
            avatar: None,
        }),
    )
    .unwrap();
    account_hex(d)
}

fn gen_of(state: &AppState) -> u64 {
    state.session_gen.load(std::sync::atomic::Ordering::SeqCst)
}

fn account_hex(d: &Dev) -> String {
    with_client(&d.state, |c| Ok(hex_encode(&c.account().account_id()))).unwrap()
}

fn messages(d: &Dev) -> Vec<StoredMessage> {
    d.state.app_data.lock().unwrap().messages.clone()
}

fn dm_read_wm(d: &Dev, peer: &str) -> Option<u64> {
    d.state
        .app_data
        .lock()
        .unwrap()
        .dm_read
        .iter()
        .find(|(p, _)| p.as_str() == peer)
        .map(|(_, ts)| *ts)
}

fn group_read_wm(d: &Dev, group_hex: &str, member: &str) -> Option<u64> {
    d.state
        .app_data
        .lock()
        .unwrap()
        .group_read
        .iter()
        .find(|(g, _)| g.as_str() == group_hex)
        .and_then(|(_, ms)| {
            ms.iter()
                .find(|(m, _)| m.as_str() == member)
                .map(|(_, ts)| *ts)
        })
}

/// 招待 → 承認 → 最初のシード配布まで済んだ 2 人のグループを作る。
fn accepted_group(a: &Dev, b: &Dev, b_hex: &str) -> ([u8; 32], String) {
    let gid = with_client(&a.state, |c| Ok(c.create_group())).unwrap();
    let ghex = hex_encode(&gid);
    invite_to_group_core(&a.state, ghex.clone(), b_hex.to_string()).unwrap();
    poll_messages_core(&b.state).unwrap();
    groups::accept_group_invite_core(&b.state, &ghex).unwrap();
    poll_messages_core(&b.state).unwrap();
    poll_messages_core(&a.state).unwrap();
    (gid, ghex)
}

/// 有効な PNG の先頭 + 任意の中身(種類の判定は先頭バイトだけを見る)。
fn png() -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    v.extend((0..300_000u32).map(|i| (i * 7 + 3) as u8)); // 断片が 2 つ以上になる大きさ
    v
}

#[test]
fn e2e_social_media_groups_and_device_link() {
    let node = start_node();
    let a = device("a", &node);
    let b = device("b", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");

    // 相互にフォロー(連絡先に追加)。プロフィールの自己紹介も取れる。
    add_contact_core(&b.state, &a_hex).unwrap();
    add_contact_core(&a.state, &b_hex).unwrap();
    {
        let d = b.state.app_data.lock().unwrap();
        let c = d.contacts.iter().find(|c| c.account_hex == a_hex).unwrap();
        assert_eq!(c.display_name, "Alice");
        assert_eq!(c.bio, "Alice の自己紹介");
        assert!(c.follow);
    }

    // --- 画像つき投稿 → 相手のタイムラインに届き、画像を復号できる ---
    let image = png();
    let r = media::upload_media_core(
        &a.state,
        format!("data:image/png;base64,{}", media::b64_encode(&image)),
    )
    .unwrap();
    social::publish_post_core(
        &a.state,
        "はじめての投稿",
        vec![format!("{}{r}", social::REF_ATT)],
    )
    .unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    let p = tl
        .iter()
        .find(|p| p.author == a_hex)
        .expect("A の投稿が B に届く")
        .clone();
    assert_eq!(p.body, "はじめての投稿");
    assert_eq!(p.atts, vec![r.clone()]);
    assert_eq!(p.author_name, "Alice");
    let url = media::get_media_core(&b.state, r.clone()).unwrap();
    let (head, body) = url.split_once(',').unwrap();
    assert_eq!(head, "data:image/png;base64");
    assert_eq!(media::b64_decode(body).unwrap(), image);

    // --- いいね・返信・リポスト → 作者の側で数と通知になる ---
    social::react_post_core(&b.state, p.key.clone(), "like".into()).unwrap();
    social::react_post_core(&b.state, p.key.clone(), "like".into()).unwrap(); // 二重は無視
    social::react_post_core(&b.state, p.key.clone(), "repost".into()).unwrap();
    social::publish_post_core(
        &b.state,
        "おめでとう",
        vec![format!("{}{}", social::REF_REPLY, p.key)],
    )
    .unwrap();
    let tl_a = fetch_timeline_core(&a.state).unwrap();
    let mine = tl_a.iter().find(|x| x.key == p.key).expect("自分の投稿");
    assert_eq!(mine.like_count, 1);
    assert_eq!(mine.reply_count, 1);
    assert_eq!(mine.repost_count, 1);
    {
        let d = a.state.app_data.lock().unwrap();
        let kinds: Vec<&str> = d.notifications.iter().map(|n| n.kind.as_str()).collect();
        assert!(
            kinds.contains(&"like") && kinds.contains(&"reply") && kinds.contains(&"repost"),
            "{kinds:?}"
        );
    }
    // B の側: 自分のいいね・リポストの状態が出る。
    let tl_b = fetch_timeline_core(&b.state).unwrap();
    let seen = tl_b.iter().find(|x| x.key == p.key).unwrap();
    assert!(seen.liked && seen.reposted);
    // いいねの取り消しが作者側の数に反映される。
    social::react_post_core(&b.state, p.key.clone(), "unlike".into()).unwrap();
    let tl_a = fetch_timeline_core(&a.state).unwrap();
    assert_eq!(tl_a.iter().find(|x| x.key == p.key).unwrap().like_count, 0);

    // --- 画像つき DM ---
    send_dm_core(
        &b.state,
        a_hex.clone(),
        "画像を送るね".into(),
        Some(vec![r.clone()]),
    )
    .unwrap();
    poll_messages_core(&a.state).unwrap();
    let got = messages(&a);
    let m = got
        .iter()
        .find(|m| m.body == "画像を送るね")
        .expect("DM が届く");
    assert_eq!(m.peer_hex, b_hex);
    assert_eq!(m.atts, vec![r.clone()]);

    // --- グループ: 招待 → 承認 → 双方向の発言 → 除去 ---
    let gid = with_client(&a.state, |c| Ok(c.create_group())).unwrap();
    let ghex = hex_encode(&gid);
    invite_to_group_core(&a.state, ghex.clone(), b_hex.clone()).unwrap();
    poll_messages_core(&b.state).unwrap(); // 招待を受ける(承認待ち。まだ参加しない)
                                           // 承認前: 招待は保留に入り、グループは一覧に出ず、シードも配らない
    assert!(
        b.state
            .app_data
            .lock()
            .unwrap()
            .pending_group_invites
            .iter()
            .any(|p| p.group_hex == ghex),
        "招待は承認待ちに入る"
    );
    assert!(
        b.state
            .app_data
            .lock()
            .unwrap()
            .pending_seed_groups
            .iter()
            .all(|p| p.group_hex != ghex),
        "承認前にシードは配らない"
    );
    groups::accept_group_invite_core(&b.state, &ghex).unwrap(); // 承認 → シード配布が始まる
    assert!(
        b.state
            .app_data
            .lock()
            .unwrap()
            .pending_group_invites
            .iter()
            .all(|p| p.group_hex != ghex),
        "承認すると保留から外れる(一覧に出る)"
    );
    poll_messages_core(&b.state).unwrap(); // 自分のシードを配る
    poll_messages_core(&a.state).unwrap(); // B のシードを受け取る
    send_group_message_core(&a.state, ghex.clone(), "グループへようこそ".into()).unwrap();
    send_group_message_core(&b.state, ghex.clone(), "よろしく".into()).unwrap();
    poll_messages_core(&b.state).unwrap();
    poll_messages_core(&a.state).unwrap();
    let gb: Vec<String> = b
        .state
        .app_data
        .lock()
        .unwrap()
        .group_messages
        .iter()
        .map(|m| m.body.clone())
        .collect();
    let ga: Vec<String> = a
        .state
        .app_data
        .lock()
        .unwrap()
        .group_messages
        .iter()
        .map(|m| m.body.clone())
        .collect();
    assert!(gb.contains(&"グループへようこそ".to_string()), "{gb:?}");
    assert!(ga.contains(&"よろしく".to_string()), "{ga:?}");
    groups::remove_member_core(&a.state, &gid, &hex_to_account(&b_hex).unwrap()).unwrap();
    poll_messages_core(&b.state).unwrap();
    assert!(
        with_client(&b.state, |c| Ok(c.group_ids()))
            .unwrap()
            .is_empty(),
        "外されたメンバーは状態を捨てる"
    );
    assert!(b
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .any(|n| n.kind == "group_removed"));

    // --- 端末リンク: A の新しい端末 J ---
    let j = device("j", &node);
    let code = devices::link_join_start_core(&j.state).unwrap();
    devices::link_accept_start_core(&a.state, code).unwrap();
    let mut codes = (Vec::new(), Vec::new());
    for _ in 0..20 {
        let js = devices::link_join_poll_core(&j.state).unwrap();
        let as_ = devices::link_accept_poll_core(&a.state).unwrap();
        if js.phase == "verify" && as_.phase == "verify" {
            codes = (js.code, as_.code);
            break;
        }
    }
    assert_eq!(codes.0.len(), 12);
    assert_eq!(codes.0, codes.1, "両端末の検証コードが一致する");
    devices::link_accept_confirm_core(&a.state).unwrap();
    let mut ready = false;
    for _ in 0..20 {
        if devices::link_join_poll_core(&j.state).unwrap().phase == "ready" {
            ready = true;
            break;
        }
    }
    assert!(ready);
    devices::link_join_finish_core(&j.state, PASSWORD.into()).unwrap();
    assert_eq!(account_hex(&j), a_hex, "同じアカウントになる");
    assert!(
        j.state
            .app_data
            .lock()
            .unwrap()
            .contacts
            .iter()
            .any(|c| c.account_hex == b_hex),
        "連絡先が写る"
    );
    publish_identity_core(&a.state, None).unwrap();
    publish_identity_core(&j.state, None).unwrap();

    // 相手からの DM は両方の端末に届く。
    send_dm_core(&b.state, a_hex.clone(), "二台とも届く?".into(), None).unwrap();
    poll_messages_core(&a.state).unwrap();
    poll_messages_core(&j.state).unwrap();
    assert!(messages(&a).iter().any(|m| m.body == "二台とも届く?"));
    assert!(messages(&j)
        .iter()
        .any(|m| m.body == "二台とも届く?" && m.peer_hex == b_hex));
    // 自分が送った DM は、別の端末にも自分の発言として写る。
    send_dm_core(&a.state, b_hex.clone(), "A から送信".into(), None).unwrap();
    poll_messages_core(&j.state).unwrap();
    assert!(messages(&j)
        .iter()
        .any(|m| m.body == "A から送信" && m.from_me && m.peer_hex == b_hex));
    poll_messages_core(&b.state).unwrap();
    assert!(messages(&b)
        .iter()
        .any(|m| m.body == "A から送信" && !m.from_me));

    // --- 端末の解除: 解除された端末は以後の公開を拒む ---
    let j_dev = with_client(&j.state, |c| {
        Ok(hex_encode(&c.account().device().device_id()))
    })
    .unwrap();
    devices::revoke_device_core(&a.state, j_dev).unwrap();
    assert_eq!(
        publish_identity_core(&j.state, None),
        Err("device revoked".to_string())
    );
    assert!(j.state.app_data.lock().unwrap().device_revoked);
    // 解除後、相手は J には暗号化しない(端末リストから外れている)。
    let jobs = discover_peer_devices(
        &b.state,
        std::slice::from_ref(&node),
        &hex_to_account(&a_hex).unwrap(),
        now(),
    )
    .unwrap();
    assert_eq!(jobs.len(), 1);
}

/// 連絡先でない相手からの DM は仮に記録され、相手を連絡先に足すとその会話に移る。
#[test]
fn e2e_dm_from_stranger_appears_after_adding_contact() {
    let node = start_node();
    let a = device("sa", &node);
    let b = device("sb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    // A だけが B を連絡先にして送る(B は A を知らない)。
    add_contact_core(&a.state, &b_hex).unwrap();
    send_dm_core(&a.state, b_hex.clone(), "はじめまして".into(), None).unwrap();
    let r = poll_messages_core(&b.state).unwrap();
    assert_eq!(r.received, 1);
    // 送信者の名乗りが端末リストで確かめられるので、連絡先に足す前から
    // A のアカウントの会話になる(確かめられない場合だけ仮の印に残る)。
    let conv0: Vec<StoredMessage> = messages(&b)
        .into_iter()
        .filter(|m| m.peer_hex == a_hex)
        .collect();
    assert_eq!(
        conv0.len(),
        1,
        "{:?}",
        messages(&b)
            .iter()
            .map(|m| m.peer_hex.clone())
            .collect::<Vec<_>>()
    );
    // B が A を連絡先に足しても、会話はそのまま続く。
    add_contact_core(&b.state, &a_hex).unwrap();
    let conv: Vec<StoredMessage> = messages(&b)
        .into_iter()
        .filter(|m| m.peer_hex == a_hex)
        .collect();
    assert_eq!(
        conv.len(),
        1,
        "{:?}",
        messages(&b)
            .iter()
            .map(|m| m.peer_hex.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(conv[0].body, "はじめまして");
}

/// dm_open(既定でオン)なら、連絡先でない相手からの DM は、送り側が添えた名乗りを
/// 端末リストで確かめてから、そのアカウントの会話になる(連絡先に足さなくても届く)。
/// オフにすると、確かめていない相手の DM は記録されない。
#[test]
fn e2e_dm_from_stranger_surfaces_after_verification() {
    let node = start_node();
    let a = device("dsa", &node);
    let b = device("dsb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&a.state, &b_hex).unwrap();
    send_dm_core(&a.state, b_hex.clone(), "はじめまして".into(), None).unwrap();
    poll_messages_core(&b.state).unwrap();
    // 確かめが通れば、仮の印ではなく A のアカウントの会話になる。
    let conv: Vec<StoredMessage> = messages(&b)
        .into_iter()
        .filter(|m| m.peer_hex == a_hex)
        .collect();
    assert_eq!(
        conv.len(),
        1,
        "{:?}",
        messages(&b)
            .iter()
            .map(|m| m.peer_hex.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(conv[0].body, "はじめまして");
    // 確かめた送信者が覚えられている(次からは確かめ直さない)。
    assert!(b
        .state
        .app_data
        .lock()
        .unwrap()
        .sender_map
        .iter()
        .any(|x| x.account_hex == a_hex));

    // dm_open をオフにすると、確かめていない相手の DM は記録されない(仮の印でも残らない)。
    with_app_data(&b.state, |d| d.dm_open = false).unwrap();
    let c = device("dsc", &node);
    let _c_hex = create_account(&c, &node, "Carol");
    add_contact_core(&c.state, &b_hex).unwrap();
    send_dm_core(&c.state, b_hex, "やあ".into(), None).unwrap();
    let before = messages(&b).len();
    poll_messages_core(&b.state).unwrap();
    let after = messages(&b);
    assert_eq!(
        after.len(),
        before,
        "{:?}",
        after.iter().map(|m| m.peer_hex.clone()).collect::<Vec<_>>()
    );
    assert!(!after
        .iter()
        .any(|m| m.peer_hex.starts_with("unknown") && m.body == "やあ"));
}

/// フォローすると、相手(連絡先でない)にフォローの通知が届く。名乗りをかたった通知は出ない。
#[test]
fn e2e_follow_notifies_the_followed_account() {
    let node = start_node();
    let a = device("fa", &node);
    let b = device("fb", &node);
    let c = device("fc", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    let _c_hex = create_account(&c, &node, "Carol");
    add_contact_core(&a.state, &b_hex).unwrap();
    social::send_follow_notice(&a.state, gen_of(&a.state), &hex_to_account(&b_hex).unwrap())
        .unwrap();
    poll_messages_core(&b.state).unwrap();
    let follows: Vec<Notif> = b
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .filter(|n| n.kind == "follow")
        .cloned()
        .collect();
    assert_eq!(follows.len(), 1);
    assert_eq!(follows[0].actor_hex, a_hex);
    assert_eq!(follows[0].text, "Alice");
    // 会話には何も入らない(本文の無い通知)。
    assert!(messages(&b).is_empty());

    // C が A を名乗って送っても、C の端末は A の端末リストに無いので通知にならない。
    add_contact_core(&c.state, &b_hex).unwrap();
    let own = own_node_addrs(&c.state);
    let nodes = effective_nodes(&c.state.app_data.lock().unwrap(), &own);
    let jobs =
        discover_peer_devices(&c.state, &nodes, &hex_to_account(&b_hex).unwrap(), now()).unwrap();
    let meta = social::AppMeta {
        follow: Some(a_hex.clone()),
        ..Default::default()
    }
    .encode();
    let mut blobs = Vec::new();
    with_client(&c.state, |cl| {
        for j in &jobs {
            blobs.push((
                j.dests.clone(),
                cl.send_text_with_app(&j.peer, "", meta.clone(), now())
                    .unwrap(),
            ));
        }
        Ok(())
    })
    .unwrap();
    persist_vault(&c.state).unwrap();
    for (d, bl) in &blobs {
        deposit_to_dests(&c.state, d, bl, now() + 3600);
    }
    b.state.app_data.lock().unwrap().notifications.clear();
    poll_messages_core(&b.state).unwrap();
    assert!(!b
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .any(|n| n.kind == "follow"));
}

/// ノードへの参照つきで手元のノードを立てる(索引の作り直しを確かめるため)。
fn start_node_with_handle() -> (
    String,
    std::sync::Arc<std::sync::Mutex<kamelio_delivery::MailboxNode>>,
) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    let server = kamelio_net::server::NodeServer::new(kamelio_delivery::MailboxNode::new());
    let handle = server.node();
    let a = addr.clone();
    std::thread::spawn(move || {
        let _ = server.serve(&a);
    });
    for _ in 0..200 {
        if NodeClient::connect(&addr).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    (addr, handle)
}

#[test]
fn e2e_public_timeline() {
    let (node, handle) = start_node_with_handle();
    let a = device("pa", &node);
    let b = device("pb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");

    // 既定で掲載される。連絡先でない B の「みんなの投稿」に出る。
    let first = social::publish_post_core(&a.state, "みんなに見せる投稿", Vec::new()).unwrap();
    let first_key = social::cached_key(&first);
    let page = social::public_timeline_core(&b.state, None).unwrap();
    assert!(page.supported);
    assert!(page.next.is_none());
    let seen = page
        .posts
        .iter()
        .find(|p| p.author == a_hex)
        .expect("連絡先でなくても見える");
    assert_eq!(seen.body, "みんなに見せる投稿");
    assert_eq!(seen.key, first_key);
    // 詳細画面から引ける(一時保持に入っている)。
    assert!(b
        .state
        .foreign_posts
        .lock()
        .unwrap()
        .iter()
        .any(|p| p.id == first.id));

    // いいね・リポストは載せない。
    social::react_post_core(&b.state, first_key.clone(), "like".into()).unwrap();
    social::react_post_core(&b.state, first_key.clone(), "repost".into()).unwrap();
    let page = social::public_timeline_core(&a.state, None).unwrap();
    assert_eq!(page.posts.len(), 1, "反応は一覧に出ない");

    // フォローしていない相手(B)の返信も、「みんなの投稿」から見つけて通知にする。
    social::publish_post_core(
        &b.state,
        "返信です",
        vec![format!("{}{first_key}", social::REF_REPLY)],
    )
    .unwrap();
    social::public_timeline_core(&a.state, None).unwrap();
    assert!(a
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .any(|n| n.kind == "reply" && n.actor_hex == b_hex));
    assert!(a
        .state
        .foreign_posts
        .lock()
        .unwrap()
        .iter()
        .any(|p| p.body == "返信です"));

    // 掲載をやめると、それ以後の投稿は載らない(公開済みのものはそのまま)。
    a.state.app_data.lock().unwrap().list_publicly = false;
    social::publish_post_core(&a.state, "載せない投稿", Vec::new()).unwrap();
    let page = social::public_timeline_core(&b.state, None).unwrap();
    assert!(page.posts.iter().all(|p| p.body != "載せない投稿"));
    assert!(page.posts.iter().any(|p| p.key == first_key));

    // ノードの再起動(索引の作り直し)後も同じ一覧になる。
    {
        let mut n = handle.lock().unwrap();
        n.rebuild_recent(now());
        assert_eq!(n.list_recent(None, now()).len(), 2);
    }
    // ブロックした相手の投稿は出さない。
    with_app_data(&b.state, |d| d.blocked.push(a_hex.clone())).unwrap();
    let page = social::public_timeline_core(&b.state, None).unwrap();
    assert!(page.posts.iter().all(|p| p.author != a_hex));
}

/// フォローしていない相手の反応(いいね・返信・メンション・引用)が通知で届き、数にも入る。
/// フォロー・解除はフォロワー一覧に反映される。投稿を削除するとフォロワーの手元からも消え、
/// 「みんなの投稿」からも外れる。プロフィールの拡張(固定投稿)も公開される。
#[test]
fn e2e_notices_followers_delete_and_pin() {
    let (node, handle) = start_node_with_handle();
    let a = device("na", &node);
    let b = device("nb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");

    // A の投稿を、A をフォローしていない B が「みんなの投稿」で見つけて反応する。
    let post = social::publish_post_core(&a.state, "元の投稿", Vec::new()).unwrap();
    let key = social::cached_key(&post);
    social::public_timeline_core(&b.state, None).unwrap();
    social::react_post_core(&b.state, key.clone(), "like".into()).unwrap();
    social::publish_post_core(
        &b.state,
        "返信",
        vec![format!("{}{key}", social::REF_REPLY)],
    )
    .unwrap();
    social::publish_post_core(
        &b.state,
        "引用",
        vec![format!("{}{key}", social::REF_REPOST)],
    )
    .unwrap();
    social::publish_post_core(
        &b.state,
        "やあ",
        vec![format!("{}{a_hex}", social::REF_MENTION)],
    )
    .unwrap();
    poll_messages_core(&a.state).unwrap();
    {
        let d = a.state.app_data.lock().unwrap();
        let kinds: Vec<&str> = d.notifications.iter().map(|n| n.kind.as_str()).collect();
        for k in ["like", "reply", "quote", "mention"] {
            assert!(kinds.contains(&k), "{k} がない: {kinds:?}");
        }
        assert!(d.notifications.iter().all(|n| n.actor_hex == b_hex));
        let agg = social::aggregate(&d, &a_hex);
        let info = social::post_info(&d, &post, &a_hex, &agg);
        assert_eq!(info.like_count, 1);
        assert_eq!(info.reply_count, 1);
        // 連絡先でない相手の名前も出る(通知で確かめたときにプロフィールを読む)。
        assert_eq!(social::identity_of(&d, &b_hex, &a_hex).0, "Bob");
    }
    // ノードの反応の数(誰の手元にも無い反応も数える)と、本文の検索。
    let counts = social::reaction_counts_core(&b.state, std::slice::from_ref(&key)).unwrap();
    assert_eq!(
        (counts[0].likes, counts[0].reposts, counts[0].replies),
        (1, 1, 1)
    );
    social::publish_post_core(&a.state, "今日の #kamelio テスト", Vec::new()).unwrap();
    let hits = social::search_public_core(&b.state, "#KAMELIO", None).unwrap();
    assert_eq!(hits.posts.len(), 1);
    assert!(social::search_public_core(&b.state, "#ない", None)
        .unwrap()
        .posts
        .is_empty());

    // つながらないときに確定した返信は待ち行列に残り、つながってから配られて通知も届く。
    let saved_nodes = std::mem::replace(
        &mut b.state.app_data.lock().unwrap().nodes,
        vec!["127.0.0.1:1".into()],
    );
    let late = social::publish_post_with(
        &b.state,
        "あとで届く返信",
        vec![format!("{}{key}", social::REF_REPLY)],
        None,
        None,
        &[],
    )
    .unwrap();
    assert!(!late.distributed);
    assert_eq!(b.state.app_data.lock().unwrap().pending_posts.len(), 1);
    b.state.app_data.lock().unwrap().nodes = saved_nodes;
    social::flush_pending_posts(&b.state);
    assert!(b.state.app_data.lock().unwrap().pending_posts.is_empty());
    poll_messages_core(&a.state).unwrap();
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .notifications
            .iter()
            .any(|n| n.kind == "reply" && n.text == "あとで届く返信"),
        "後から配った返信の通知が届く"
    );
    // 通知を送れなかった相手(端末情報が見つからない)は待ち行列に残り、間隔を空けて試し直す。
    let ghost = "77".repeat(32);
    let m = social::publish_post_core(
        &b.state,
        "@ghost",
        vec![format!("{}{ghost}", social::REF_MENTION)],
    )
    .unwrap();
    {
        let d = b.state.app_data.lock().unwrap();
        assert_eq!(d.pending_posts.len(), 1);
        let p = &d.pending_posts[0];
        assert_eq!(
            (p.key.as_str(), p.placed, p.targets.clone()),
            (social::cached_key(&m).as_str(), true, vec![ghost.clone()])
        );
    }
    social::flush_pending_posts(&b.state); // まだ試し直しの時刻ではない
    assert_eq!(b.state.app_data.lock().unwrap().pending_posts.len(), 1);
    b.state.app_data.lock().unwrap().pending_posts.clear();

    // フォローとその解除。
    add_contact_core(&b.state, &a_hex).unwrap();
    social::send_follow_notice(&b.state, gen_of(&b.state), &hex_to_account(&a_hex).unwrap())
        .unwrap();
    poll_messages_core(&a.state).unwrap();
    assert_eq!(a.state.app_data.lock().unwrap().followers.len(), 1);
    social::send_unfollow_notice(&b.state, gen_of(&b.state), &hex_to_account(&a_hex).unwrap())
        .unwrap();
    poll_messages_core(&a.state).unwrap();
    assert!(a.state.app_data.lock().unwrap().followers.is_empty());
    // 前に置かれた確かめられない名乗り(B の端末でない鍵)は、本物のフォローを待たせない。
    // 本物を確かめて反映したら、同じアカウントの前の名乗りは置き換えられて外れる。
    a.state
        .app_data
        .lock()
        .unwrap()
        .pending_claims
        .push(social::Claim::Follow(b_hex.clone(), "ab".repeat(32)));
    social::send_follow_notice(&b.state, gen_of(&b.state), &hex_to_account(&a_hex).unwrap())
        .unwrap();
    poll_messages_core(&a.state).unwrap();
    {
        let d = a.state.app_data.lock().unwrap();
        assert_eq!(d.followers.len(), 1, "偽の名乗りが本物のフォローを止めない");
        assert!(
            d.pending_claims.is_empty(),
            "置き換えられた名乗りは外れる: {:?}",
            d.pending_claims.len()
        );
    }
    social::send_unfollow_notice(&b.state, gen_of(&b.state), &hex_to_account(&a_hex).unwrap())
        .unwrap();
    poll_messages_core(&a.state).unwrap();
    assert!(a.state.app_data.lock().unwrap().followers.is_empty());

    // 削除: B(フォロー中)のタイムラインから消え、ノードの中身も置き換わる。
    fetch_timeline_core(&b.state).unwrap();
    assert!(social::timeline_view(&b.state, &b_hex)
        .unwrap()
        .iter()
        .any(|p| p.key == key));
    // 削除の時点でつながっていないノードが持つ元の投稿(後で印に置き換わることを確かめる)。
    let original = {
        let k = social::parse_post_key(&key).unwrap();
        let nk = kamelio_client::social::post_key(&k.author, &k.device, k.key_seq);
        let (_, bytes) = handle
            .lock()
            .unwrap()
            .objects
            .get(kamelio_net::protocol::objkind::POST, &nk, now())
            .unwrap();
        (nk, bytes)
    };
    extras::delete_post_core(&a.state, key.clone()).unwrap();
    fetch_timeline_core(&b.state).unwrap();
    assert!(!social::timeline_view(&b.state, &b_hex)
        .unwrap()
        .iter()
        .any(|p| p.key == key));
    assert!(!social::timeline_view(&a.state, &a_hex)
        .unwrap()
        .iter()
        .any(|p| p.key == key));
    let page = social::public_timeline_core(&b.state, None).unwrap();
    assert!(
        page.posts.iter().all(|p| p.key != key),
        "削除した投稿は一覧に出ない"
    );
    {
        let k = social::parse_post_key(&key).unwrap();
        let nk = kamelio_client::social::post_key(&k.author, &k.device, k.key_seq);
        let mut n = handle.lock().unwrap();
        let (ver, obj) = n
            .objects
            .get(kamelio_net::protocol::objkind::POST, &nk, now())
            .unwrap();
        assert_eq!((ver, obj.as_slice()), (2, extras::DELETED_MARKER));
    }
    // 削除した投稿は期限延長で置き直さない(置き直そうとして失敗にもならない)。
    // 削除の時点でつながらなかったノードにも、延長の機会に削除の印が届く。
    let (node2, handle2) = start_node_with_handle();
    handle2
        .lock()
        .unwrap()
        .objects
        .put(
            kamelio_net::protocol::objkind::POST,
            &original.0,
            1,
            original.1.clone(),
            now() + 86400,
            now(),
        )
        .unwrap();
    // 身元(ルート鍵・端末リスト)は識別情報の定期的な出し直しで届いている(ノードは削除の投稿を
    // 確かめてからでないと削除の印を受け付けない)。
    {
        let acc = hex_to_account(&a_hex).unwrap();
        let mut n1 = handle.lock().unwrap();
        let mut n2 = handle2.lock().unwrap();
        for kind in [
            kamelio_net::protocol::objkind::ROOT_KEY,
            kamelio_net::protocol::objkind::DEVICE_LIST,
        ] {
            let (v, b) = n1.objects.get(kind, &acc, now()).unwrap();
            n2.objects
                .put(kind, &acc, v, b, now() + 86400, now())
                .unwrap();
        }
    }
    a.state.app_data.lock().unwrap().nodes.push(node2.clone());
    refresh_own_posts(&a.state).unwrap();
    {
        let mut n2 = handle2.lock().unwrap();
        let (ver, obj) = n2
            .objects
            .get(kamelio_net::protocol::objkind::POST, &original.0, now())
            .unwrap();
        assert_eq!((ver, obj.as_slice()), (2, extras::DELETED_MARKER));
    }

    // 固定投稿(プロフィールの拡張)。
    let pinned = social::publish_post_core(&a.state, "固定する投稿", Vec::new()).unwrap();
    let pkey = social::cached_key(&pinned);
    extras::pin_post_core(&a.state, &pkey, None).unwrap();
    let acc = hex_to_account(&a_hex).unwrap();
    let node_pin = || {
        let mut conn = NodeClient::connect(&node).unwrap();
        let root = Client::fetch_root_key(&mut conn, &acc).unwrap().unwrap();
        let ext = Client::fetch_profile_ext(&mut conn, &acc, &root)
            .unwrap()
            .unwrap();
        // 他人の投稿は固定として扱わない。
        assert!(extras::sanitize_ext(&b_hex, &ext.header_ref, &ext.pinned)
            .1
            .is_empty());
        extras::sanitize_ext(&a_hex, &ext.header_ref, &ext.pinned).1
    };
    assert_eq!(node_pin(), pkey);
    // 削除した投稿は固定できない。
    assert_eq!(
        extras::pin_post_core(&a.state, &key, None),
        Err("削除した投稿は固定できません".to_string())
    );
    // 固定が別の投稿なら、削除した投稿の「固定を外す」はそのまま残す。
    extras::publish_profile_ext_with(
        &a.state,
        Some(extras::ExtChange::Unpin(key.clone())),
        None,
        None,
    )
    .unwrap();
    // 操作を始めた後にアカウントが切り替わっていたら、拡張も投稿も出さない(別のアカウントの
    // 署名で元のアカウントの投稿キーを出すと結びつきが分かる)。
    let stale = gen_of(&a.state).wrapping_sub(1);
    assert_eq!(
        extras::publish_profile_ext_with(
            &a.state,
            Some(extras::ExtChange::Unpin(key.clone())),
            None,
            Some(stale)
        ),
        Err(social::ACCOUNT_SWITCHED.to_string())
    );
    let seq_before = a
        .state
        .client
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .feed_sequence()
        .0;
    assert_eq!(
        social::publish_post_with(&a.state, "x", vec![], None, Some(stale), &[]).err(),
        Some(social::ACCOUNT_SWITCHED.to_string())
    );
    assert_eq!(
        a.state
            .client
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .feed_sequence()
            .0,
        seq_before
    );
    assert_eq!(node_pin(), pkey);
    assert_eq!(a.state.app_data.lock().unwrap().pinned_post, pkey);
    // 固定中の投稿を削除すると、手元とノードの両方で固定が外れる。
    extras::delete_post_core(&a.state, pkey.clone()).unwrap();
    assert!(a.state.app_data.lock().unwrap().pinned_post.is_empty());
    assert!(node_pin().is_empty());
}

/// 固定 → 解除 → 再固定を行っても、プロフィール経路の投稿情報に反応数が残る。
/// (画面側の固定投稿カードが別経路で描画されるため、エンジン側の供給を先に保証する)。
#[test]
fn e2e_repin_keeps_like_counts_in_profile_data() {
    let node = start_node();
    let a = device("pa", &node);
    let b = device("pb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");

    let post = social::publish_post_core(&a.state, "固定する投稿", Vec::new()).unwrap();
    let key = social::cached_key(&post);
    // フォローしていない B が「みんなの投稿」で見つけていいねし、A に通知が届く。
    social::public_timeline_core(&b.state, None).unwrap();
    social::react_post_core(&b.state, key.clone(), "like".into()).unwrap();
    poll_messages_core(&a.state).unwrap();
    assert_eq!(
        social::get_post_core(&a.state, key.clone())
            .unwrap()
            .unwrap()
            .like_count,
        1
    );

    extras::pin_post_core(&a.state, &key, None).unwrap();
    extras::pin_post_core(&a.state, "", None).unwrap();
    extras::pin_post_core(&a.state, &key, None).unwrap();

    let view = social::fetch_user_core(&a.state, a_hex.clone()).unwrap();
    assert!(view.is_self);
    assert_eq!(view.pinned, key);
    let listed = view
        .posts
        .iter()
        .find(|p| p.key == key)
        .expect("自分の投稿");
    assert_eq!(
        listed.like_count, 1,
        "プロフィールの投稿一覧でもいいねが残る"
    );
    let single = social::get_post_core(&a.state, key.clone())
        .unwrap()
        .expect("固定投稿を取得");
    assert_eq!(
        single.like_count, 1,
        "固定カードが使う個別取得でもいいねが残る"
    );
}

/// グループ招待は承認制: 承認前は参加せず、拒否すれば作成者が名簿から外す。
#[test]
fn e2e_group_invite_needs_acceptance() {
    let node = start_node();
    let a = device("ga", &node);
    let b = device("gb", &node);
    let _a_hex = create_account(&a, &node, "Aoba");
    let b_hex = create_account(&b, &node, "Bobi");

    // 招待 → 受け取ると承認待ちに入る(参加はしない)。
    let gid = with_client(&a.state, |c| Ok(c.create_group())).unwrap();
    let ghex = hex_encode(&gid);
    invite_to_group_core(&a.state, ghex.clone(), b_hex.clone()).unwrap();
    for round in 0..4 {
        poll_messages_core(&b.state).unwrap();
        if b.state
            .app_data
            .lock()
            .unwrap()
            .pending_group_invites
            .iter()
            .any(|p| p.group_hex == ghex)
        {
            break;
        }
        assert!(round < 3, "招待は承認待ちに入る(4 回のポーリング内)");
    }
    assert!(
        b.state
            .app_data
            .lock()
            .unwrap()
            .pending_group_invites
            .iter()
            .any(|p| p.group_hex == ghex),
        "招待は承認待ちに入る"
    );
    assert!(
        b.state
            .app_data
            .lock()
            .unwrap()
            .notifications
            .iter()
            .any(|n| n.kind == "group_invite"),
        "招待の通知が出る"
    );

    // 拒否すると、手元の状態は消え、作成者に退出の通知が届く。
    groups::leave_group_core(&b.state, &ghex).unwrap();
    assert!(
        with_client(&b.state, |c| Ok(c.group_ids()))
            .unwrap()
            .is_empty(),
        "拒否したら暗号状態も捨てる"
    );
    assert!(
        b.state
            .app_data
            .lock()
            .unwrap()
            .pending_group_invites
            .iter()
            .all(|p| p.group_hex != ghex),
        "承認待ちからも消える"
    );
    poll_messages_core(&a.state).unwrap();
    let b_account = hex_to_account(&b_hex).unwrap();
    assert!(
        with_client(&a.state, |c| Ok(c
            .group_members(&gid)
            .iter()
            .all(|m| m.account != b_account)))
        .unwrap(),
        "作成者の名簿から外れる"
    );
}

/// グループの返信エンベロープと既読水位: 返信の往復・制御が履歴に残らないこと・
/// 旧平文との混在パース・既読数の計算を通しで確かめる。
#[test]
fn e2e_group_replies_and_read_watermarks() {
    let node = start_node();
    let a = device("gra", &node);
    let b = device("grb", &node);
    let c = device("grc", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    let c_hex = create_account(&c, &node, "Carol");
    add_contact_core(&a.state, &b_hex).unwrap();
    add_contact_core(&a.state, &c_hex).unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();
    add_contact_core(&c.state, &a_hex).unwrap();

    // 3 人のグループを作り、2 人とも承認してシードを配らせる。
    let gid = with_client(&a.state, |cl| Ok(cl.create_group())).unwrap();
    let ghex = hex_encode(&gid);
    invite_to_group_core(&a.state, ghex.clone(), b_hex.clone()).unwrap();
    invite_to_group_core(&a.state, ghex.clone(), c_hex.clone()).unwrap();
    poll_messages_core(&b.state).unwrap();
    poll_messages_core(&c.state).unwrap();
    groups::accept_group_invite_core(&b.state, &ghex).unwrap();
    groups::accept_group_invite_core(&c.state, &ghex).unwrap();
    poll_messages_core(&b.state).unwrap();
    poll_messages_core(&c.state).unwrap();
    poll_messages_core(&a.state).unwrap();
    poll_messages_core(&b.state).unwrap();
    poll_messages_core(&c.state).unwrap();

    // 新規送信は mid つきのエンベロープで、全員に届く。
    send_group_message_core(&a.state, ghex.clone(), "元の発言".into()).unwrap();
    poll_messages_core(&b.state).unwrap();
    poll_messages_core(&c.state).unwrap();
    let original = {
        let d = b.state.app_data.lock().unwrap();
        d.group_messages
            .iter()
            .find(|m| m.group_hex == ghex && m.body == "元の発言")
            .expect("元の発言が届く")
            .clone()
    };
    let mid = original.mid.clone().expect("新規送信には mid がある");
    assert!(valid_mid(&mid));
    assert!(
        group_has_unread(&b.state.app_data.lock().unwrap(), &ghex, &b_hex),
        "他メンバーの新着でグループが未読になる"
    );
    assert!(
        !group_has_unread(&a.state.app_data.lock().unwrap(), &ghex, &a_hex),
        "自分の発言だけではグループは未読にならない"
    );

    // 返信を往復させる。参照先が手元にあれば、表示用の引用は埋め込み抜粋でなく
    // ローカルの原文から作られる。送信側の解決は mid ではなく手元の履歴 ID から行う
    // (mid は他メンバーが再利用できるため)。
    send_group_message_reply_core(
        &b.state,
        ghex.clone(),
        "返信です".into(),
        Some(&original.id),
    )
    .unwrap();
    poll_messages_core(&a.state).unwrap();
    poll_messages_core(&c.state).unwrap();
    {
        let d = a.state.app_data.lock().unwrap();
        let reply = d
            .group_messages
            .iter()
            .find(|m| m.group_hex == ghex && m.body == "返信です")
            .expect("返信が届く");
        let embedded = reply.reply.as_ref().expect("返信参照が残る");
        assert_eq!(embedded.mid, mid);
        assert_eq!(embedded.sender, a_hex);
        let shown = group_reply_info(&d, reply).expect("引用を組み立てられる");
        assert_eq!(shown.excerpt, "元の発言");
        assert_eq!(shown.sender, a_hex);
    }

    // mid 重複攻撃: 別メンバーが被害者の mid を使い回しても、sender+mid で束縛した
    // 参照は被害者の本文へ解決される。同じ sender+mid の再送は重複として無視する。
    for body in ["攻撃者の紛らわしい本文", "攻撃者の二送目"] {
        let hostile = GroupEnvelope::Message {
            mid: mid.clone(),
            body: body.into(),
            reply: None,
        };
        send_group_envelope_core(&b.state, ghex.clone(), &hostile, None).unwrap();
    }
    poll_messages_core(&a.state).unwrap();
    poll_messages_core(&c.state).unwrap();
    {
        let d = a.state.app_data.lock().unwrap();
        let hostile: Vec<_> = d
            .group_messages
            .iter()
            .filter(|m| {
                m.group_hex == ghex
                    && m.sender_hex == b_hex
                    && m.mid.as_deref() == Some(mid.as_str())
            })
            .collect();
        assert_eq!(hostile.len(), 1, "同じ sender+mid は 1 件だけ");
        assert_eq!(hostile[0].body, "攻撃者の紛らわしい本文");
    }
    let c_original_id = {
        let d = c.state.app_data.lock().unwrap();
        d.group_messages
            .iter()
            .find(|m| m.group_hex == ghex && m.body == "元の発言")
            .expect("C にも元の発言が届く")
            .id
            .clone()
    };
    send_group_message_reply_core(
        &c.state,
        ghex.clone(),
        "被害者への返信".into(),
        Some(&c_original_id),
    )
    .unwrap();
    poll_messages_core(&a.state).unwrap();
    {
        let d = a.state.app_data.lock().unwrap();
        let reply = d
            .group_messages
            .iter()
            .find(|m| m.group_hex == ghex && m.body == "被害者への返信")
            .expect("mid 重複後の返信が届く");
        let shown = group_reply_info(&d, reply).expect("引用を組み立てられる");
        assert_eq!(
            (shown.sender.as_str(), shown.excerpt.as_str()),
            (a_hex.as_str(), "元の発言"),
            "mid 重複で参照先が歪まない"
        );
    }

    // 旧平文・新エンベロープ・制御エンベロープを混在で解釈できる。
    match parse_group_plaintext("古い平文".as_bytes()) {
        GroupPlaintext::Message { mid, body, reply } => {
            assert_eq!((mid, body.as_str(), reply), (None, "古い平文", None));
        }
        _ => panic!("旧平文を本文として読める"),
    }
    let encoded = encode_group_envelope(&GroupEnvelope::Message {
        mid: mid.clone(),
        body: "新しい本文".into(),
        reply: None,
    });
    match parse_group_plaintext(&encoded) {
        GroupPlaintext::Message { mid: got, body, .. } => {
            assert_eq!((got, body), (Some(mid.clone()), "新しい本文".to_string()))
        }
        _ => panic!("エンベロープを本文として読める"),
    }
    let read_encoded = encode_group_envelope(&GroupEnvelope::Read { wm: 42 });
    assert!(matches!(
        parse_group_plaintext(&read_encoded),
        GroupPlaintext::Read { wm: 42 }
    ));
    assert!(matches!(
        parse_group_plaintext(&[0xff, b'K', b'1', 0xff]),
        GroupPlaintext::Drop
    ));

    // B が開いた既読水位は制御メッセージとして届き、履歴には残らない。
    // 既読フラグは立つが新着件数には入らない。
    let before_a = a.state.app_data.lock().unwrap().group_messages.len();
    let before_c = c.state.app_data.lock().unwrap().group_messages.len();
    mark_group_read_core(&b.state, &ghex).unwrap();
    assert!(
        !group_has_unread(&b.state.app_data.lock().unwrap(), &ghex, &b_hex),
        "開くとグループは既読になる"
    );
    let ra = poll_messages_core(&a.state).unwrap();
    poll_messages_core(&c.state).unwrap();
    assert_eq!((ra.received, ra.read_receipts_advanced), (0, true));
    assert_eq!(
        a.state.app_data.lock().unwrap().group_messages.len(),
        before_a,
        "制御は履歴に残さない"
    );
    assert_eq!(
        c.state.app_data.lock().unwrap().group_messages.len(),
        before_c,
        "制御は履歴に残さない"
    );
    let watermarks = {
        let d = a.state.app_data.lock().unwrap();
        d.group_read
            .iter()
            .find(|(g, _)| *g == ghex)
            .map(|(_, ms)| ms.clone())
            .expect("A に B の水位が記録される")
    };
    assert_eq!(
        watermarks
            .iter()
            .find(|(m, _)| *m == b_hex)
            .map(|(_, ts)| *ts),
        Some(original.at)
    );

    // 水位が進んでいないときは送り直さない(間引き時刻だけを過去に戻して確かめる)。
    let key = format!("g:{b_hex}:{ghex}");
    note_read_sent(&key, now().saturating_sub(61), original.at);
    mark_group_read_core(&b.state, &ghex).unwrap();
    assert!(read_send_allowed(&key, now()), "水位が進まないのに再送した");

    // 巨大な水位は受信側で時計ずれの上限に丸める。
    send_group_envelope_core(
        &b.state,
        ghex.clone(),
        &GroupEnvelope::Read { wm: u64::MAX },
        None,
    )
    .unwrap();
    let ra = poll_messages_core(&a.state).unwrap();
    assert_eq!((ra.received, ra.read_receipts_advanced), (0, true));
    let clamped = {
        let d = a.state.app_data.lock().unwrap();
        d.group_read
            .iter()
            .find(|(g, _)| *g == ghex)
            .and_then(|(_, ms)| ms.iter().find(|(m, _)| *m == b_hex).map(|(_, ts)| *ts))
            .expect("巨大な水位も丸めて記録する")
    };
    assert!(
        clamped <= now().saturating_add(MAX_CLOCK_SKEW_SECS),
        "wm={clamped}"
    );

    // 既読 n は現在のメンバー(自分以外)のうち水位 >= 発言 at の人数。
    // まだ C の水位は無いので 1。C の水位を足せば 2 になる(後退させても減らない)。
    let members = vec![b_hex.clone(), c_hex.clone()];
    assert_eq!(group_read_count(&watermarks, &members, original.at), 1);
    let mut two = watermarks.clone();
    two.push((c_hex.clone(), original.at));
    assert_eq!(group_read_count(&two, &members, original.at), 2);

    // B を名簿から外すと、配布を受けた側でも既読水位から B が落ちる
    // (残っていると 32 人の保存枠を占有し、新しいメンバーの水位を覚えられない)。
    let has_b = |d: &Dev| {
        d.state
            .app_data
            .lock()
            .unwrap()
            .group_read
            .iter()
            .find(|(g, _)| *g == ghex)
            .is_some_and(|(_, ms)| ms.iter().any(|(m, _)| *m == b_hex))
    };
    assert!(has_b(&a) && has_b(&c));
    groups::remove_member_core(&a.state, &gid, &hex_to_account(&b_hex).unwrap()).unwrap();
    poll_messages_core(&c.state).unwrap();
    assert!(!has_b(&a), "作成者側で非メンバーの水位を残さない");
    assert!(!has_b(&c), "名簿更新を受けた側でも非メンバーの水位を落とす");
}

/// DM の既読水位: 開いた側の水位が送信側に既読として見え、
/// 制御メッセージは履歴に残らない。水位は単調増加で、未確認の送信者の分は保存しない。
#[test]
fn e2e_dm_read_watermark() {
    let node = start_node();
    let a = device("dra", &node);
    let b = device("drb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&a.state, &b_hex).unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();

    send_dm_core(&b.state, a_hex.clone(), "読んだ?".into(), None).unwrap();
    poll_messages_core(&a.state).unwrap();
    let at = messages(&a)
        .iter()
        .find(|m| m.peer_hex == b_hex && m.body == "読んだ?")
        .expect("DM が届く")
        .at;

    assert!(
        dm_has_unread(&a.state.app_data.lock().unwrap(), &b_hex),
        "新着の相手の発言で未読になる"
    );

    // A が会話を開くと水位だけの AppMeta が B に届く。B の履歴には何も増えず、
    // 新着件数にもならないが、UI を更新するための既読フラグは立つ。
    let before = messages(&b).len();
    mark_dm_read_core(&a.state, &b_hex).unwrap();
    let r = poll_messages_core(&b.state).unwrap();
    assert_eq!(
        (r.received, r.read_receipts_advanced),
        (0, true),
        "既読制御は新着件数に入れない"
    );
    assert_eq!(messages(&b).len(), before, "既読の制御は履歴に記録しない");
    let wm = b
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_read
        .iter()
        .find(|(p, _)| *p == a_hex)
        .map(|(_, ts)| *ts)
        .expect("送信側に相手の水位が見える");
    assert_eq!(wm, at, "水位は見た相手のメッセージの最大 at");
    assert!(
        !dm_has_unread(&a.state.app_data.lock().unwrap(), &b_hex),
        "開くと既読になる"
    );

    // 自分の発言では未読を立てない。
    send_dm_core(&a.state, b_hex.clone(), "自分の発言".into(), None).unwrap();
    assert!(!dm_has_unread(&a.state.app_data.lock().unwrap(), &b_hex));
    // 水位が進んでいないときは送り直さない。60 秒の間引きを外して確かめるため、
    // 前回送信時刻だけを過去に動かす(水位は同じまま)。送れば送信時刻が現在に更新され、
    // 送らなければ過去のままなので read_send_allowed は true のまま返る。
    let key = format!("d:{a_hex}:{b_hex}");
    note_read_sent(&key, now().saturating_sub(61), at);
    mark_dm_read_core(&a.state, &b_hex).unwrap();
    assert!(read_send_allowed(&key, now()), "水位が進まないのに再送した");

    // 開いた時刻より後の相手の発言では再び未読になる
    // (秒精度の時刻なので、開いた時刻を 1 秒戻して「少し前に開いた」状態を作る)。
    with_app_data(&a.state, |d| {
        if let Some((_, ts)) = d.dm_opened.iter_mut().find(|(p, _)| *p == b_hex) {
            *ts = ts.saturating_sub(1);
        }
    })
    .unwrap();
    send_dm_core(&b.state, a_hex.clone(), "もう一件".into(), None).unwrap();
    poll_messages_core(&a.state).unwrap();
    assert!(
        dm_has_unread(&a.state.app_data.lock().unwrap(), &b_hex),
        "開いた後の新着で再び未読になる"
    );

    // 巨大な水位は受信側で「今 + 時計ずれの上限」に丸める(並べ替え・比較を壊さない)。
    social::send_app_meta(
        &b.state,
        gen_of(&b.state),
        &hex_to_account(&a_hex).unwrap(),
        social::AppMeta {
            wm: Some(u64::MAX),
            ..Default::default()
        },
    )
    .unwrap();
    let r = poll_messages_core(&a.state).unwrap();
    assert_eq!((r.received, r.read_receipts_advanced), (0, true));
    let wm = a
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_read
        .iter()
        .find(|(p, _)| *p == b_hex)
        .map(|(_, ts)| *ts)
        .expect("巨大な水位も丸めて記録する");
    assert!(wm <= now().saturating_add(MAX_CLOCK_SKEW_SECS), "wm={wm}");

    // 単調増加: 低い値で上書きされず、高い値では進む。連絡先でも確かめ済みでもない
    // 送信者の水位は保存しない(フォロー外 DM による保存領域の無界化を防ぐ)。
    let mut d = AppData::new();
    d.contacts.push(Contact {
        account_hex: a_hex.clone(),
        display_name: "Alice".into(),
        devices: Vec::new(),
        bio: String::new(),
        avatar: String::new(),
        follow: true,
        verified_fp: String::new(),
    });
    record_dm_read(&mut d, &a_hex, 100);
    record_dm_read(&mut d, &a_hex, 50);
    assert_eq!(
        d.dm_read
            .iter()
            .find(|(p, _)| *p == a_hex)
            .map(|(_, ts)| *ts),
        Some(100)
    );
    record_dm_read(&mut d, &a_hex, 150);
    assert_eq!(
        d.dm_read
            .iter()
            .find(|(p, _)| *p == a_hex)
            .map(|(_, ts)| *ts),
        Some(150)
    );
    let stranger = "77".repeat(32);
    record_dm_read(&mut d, &stranger, 999);
    assert!(!d.dm_read.iter().any(|(p, _)| *p == stranger));
}

/// 間引き中に進んだ DM の既読水位は、新着がなくても trailing edge で送られる。
#[test]
fn e2e_dm_read_watermark_trailing_edge() {
    let node = start_node();
    let a = device("dtra", &node);
    let b = device("dtrb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&a.state, &b_hex).unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();

    send_dm_core(&b.state, a_hex.clone(), "最初".into(), None).unwrap();
    poll_messages_core(&a.state).unwrap();
    let first_at = messages(&a)
        .iter()
        .find(|m| m.peer_hex == b_hex && m.body == "最初")
        .expect("最初の DM が届く")
        .at;
    mark_dm_read_core(&a.state, &b_hex).unwrap();
    poll_messages_core(&b.state).unwrap();
    let key = format!("d:{a_hex}:{b_hex}");
    let wm1 = dm_read_wm(&b, &a_hex).expect("最初の水位が送られる");
    assert_eq!(wm1, first_at);

    // 水位が確実に進むように秒境界を越えてから 2 通目を送る。
    std::thread::sleep(std::time::Duration::from_millis(1100));
    send_dm_core(&b.state, a_hex.clone(), "二件目".into(), None).unwrap();
    poll_messages_core(&a.state).unwrap();
    let second_at = messages(&a)
        .iter()
        .find(|m| m.peer_hex == b_hex && m.body == "二件目")
        .expect("二件目が届く")
        .at;
    assert!(second_at > first_at, "{second_at} <= {first_at}");
    mark_dm_read_core(&a.state, &b_hex).unwrap();
    assert!(
        pending_reads_snapshot(false)
            .iter()
            .any(|p| p.key == key && p.wm == second_at),
        "間引き中の進捗は pending に残る"
    );
    poll_messages_core(&b.state).unwrap();
    assert_eq!(
        dm_read_wm(&b, &a_hex),
        Some(wm1),
        "間引き中はまだ古い水位のまま"
    );

    // 60 秒待たずに trailing edge を確かめるため、最後に送れた時刻だけを過去へ動かす
    // (送れた水位は wm1 のままにする)。A への新着がなくても poll 末尾で送られるはず。
    note_read_sent(
        &key,
        now().saturating_sub(READ_RECEIPT_RESEND_SECS + 1),
        wm1,
    );
    let r = poll_messages_core(&a.state).unwrap();
    assert_eq!(r.received, 0, "新着なしの poll で trailing edge を試す");
    poll_messages_core(&b.state).unwrap();
    assert_eq!(dm_read_wm(&b, &a_hex), Some(second_at));
    assert!(
        pending_reads_snapshot(false).iter().all(|p| p.key != key),
        "送れた水位は pending から消える"
    );
}

/// 間引き中に進んだグループの既読水位も、新着なしの poll で trailing edge 送信される。
#[test]
fn e2e_group_read_watermark_trailing_edge() {
    let node = start_node();
    let a = device("gtra", &node);
    let b = device("gtrb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&a.state, &b_hex).unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();
    let (_gid, ghex) = accepted_group(&a, &b, &b_hex);

    send_group_message_core(&a.state, ghex.clone(), "最初の発言".into()).unwrap();
    poll_messages_core(&b.state).unwrap();
    let first_at = b
        .state
        .app_data
        .lock()
        .unwrap()
        .group_messages
        .iter()
        .find(|m| m.group_hex == ghex && m.body == "最初の発言")
        .expect("最初のグループ発言が届く")
        .at;
    mark_group_read_core(&b.state, &ghex).unwrap();
    poll_messages_core(&a.state).unwrap();
    let key = format!("g:{b_hex}:{ghex}");
    let wm1 = group_read_wm(&a, &ghex, &b_hex).expect("最初の水位が送られる");
    assert_eq!(wm1, first_at);

    std::thread::sleep(std::time::Duration::from_millis(1100));
    send_group_message_core(&a.state, ghex.clone(), "二件目の発言".into()).unwrap();
    poll_messages_core(&b.state).unwrap();
    let second_at = b
        .state
        .app_data
        .lock()
        .unwrap()
        .group_messages
        .iter()
        .find(|m| m.group_hex == ghex && m.body == "二件目の発言")
        .expect("二件目が届く")
        .at;
    assert!(second_at > first_at, "{second_at} <= {first_at}");
    mark_group_read_core(&b.state, &ghex).unwrap();
    assert!(
        pending_reads_snapshot(true)
            .iter()
            .any(|p| p.key == key && p.wm == second_at),
        "間引き中の進捗は pending に残る"
    );
    poll_messages_core(&a.state).unwrap();
    assert_eq!(
        group_read_wm(&a, &ghex, &b_hex),
        Some(wm1),
        "間引き中はまだ古い水位のまま"
    );

    note_read_sent(
        &key,
        now().saturating_sub(READ_RECEIPT_RESEND_SECS + 1),
        wm1,
    );
    let r = poll_messages_core(&b.state).unwrap();
    assert_eq!(r.received, 0, "新着なしの poll で trailing edge を試す");
    poll_messages_core(&a.state).unwrap();
    assert_eq!(group_read_wm(&a, &ghex, &b_hex), Some(second_at));
    assert!(
        pending_reads_snapshot(true).iter().all(|p| p.key != key),
        "送れた水位は pending から消える"
    );
}

/// OS 通知は収集時ではなく取り出し時の設定で評価する: 後からミュートした相手は出ず、
/// 本文を隠す設定にした通知には本文が残らない。
#[test]
fn e2e_os_notifications_evaluate_mute_and_body_at_drain() {
    let node = start_node();
    let a = device("osa", &node);
    let b = device("osb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&a.state, &b_hex).unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();

    // 1 通目は受信・永続化の時点ではミュートしていないが、drain 前にミュートしたら出ない。
    send_dm_core(&b.state, a_hex.clone(), "秘密の本文".into(), None).unwrap();
    poll_messages_core(&a.state).unwrap();
    with_app_data(&a.state, |d| d.muted_accounts.push(b_hex.clone())).unwrap();
    assert!(
        drain_os_notifications(&a.state).is_empty(),
        "drain 時にミュートした相手は出さない"
    );

    // 2 通目: drain 前に本文を隠す設定にすると、本文ではなく定型文だけになる。
    with_app_data(&a.state, |d| {
        d.muted_accounts.clear();
        d.notify_body = false;
    })
    .unwrap();
    send_dm_core(&b.state, a_hex.clone(), "二通目の秘密".into(), None).unwrap();
    poll_messages_core(&a.state).unwrap();
    let hidden = drain_os_notifications(&a.state);
    assert_eq!(hidden.len(), 1);
    assert_eq!(
        (hidden[0].title.as_str(), hidden[0].body.as_str()),
        ("kamelio", "新しいメッセージ")
    );

    // 3 通目: 設定を戻せば、次に取り出すものは本文つきで組み立てられる。
    with_app_data(&a.state, |d| d.notify_body = true).unwrap();
    send_dm_core(&b.state, a_hex, "三番目の秘密".into(), None).unwrap();
    poll_messages_core(&a.state).unwrap();
    let shown = drain_os_notifications(&a.state);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].title, "Bob");
    assert!(shown[0].body.contains("三番目の秘密"), "{}", shown[0].body);
}
