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
    let dir = std::env::temp_dir().join(format!("kamelio-e2e-{name}-{}-{nanos}", std::process::id()));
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
    crate::install_new_account(&d.state, client, entropy, Zeroizing::new(PASSWORD.into()), ad).unwrap();
    publish_identity_core(
        &d.state,
        Some(ProfileInput { name: name.into(), bio: format!("{name} の自己紹介"), avatar: None }),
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
    let r = media::upload_media_core(&a.state, format!("data:image/png;base64,{}", media::b64_encode(&image))).unwrap();
    social::publish_post_core(&a.state, "はじめての投稿", vec![format!("{}{r}", social::REF_ATT)]).unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    let p = tl.iter().find(|p| p.author == a_hex).expect("A の投稿が B に届く").clone();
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
    social::publish_post_core(&b.state, "おめでとう", vec![format!("{}{}", social::REF_REPLY, p.key)]).unwrap();
    let tl_a = fetch_timeline_core(&a.state).unwrap();
    let mine = tl_a.iter().find(|x| x.key == p.key).expect("自分の投稿");
    assert_eq!(mine.like_count, 1);
    assert_eq!(mine.reply_count, 1);
    assert_eq!(mine.repost_count, 1);
    {
        let d = a.state.app_data.lock().unwrap();
        let kinds: Vec<&str> = d.notifications.iter().map(|n| n.kind.as_str()).collect();
        assert!(kinds.contains(&"like") && kinds.contains(&"reply") && kinds.contains(&"repost"), "{kinds:?}");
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
    send_dm_core(&b.state, a_hex.clone(), "画像を送るね".into(), Some(vec![r.clone()])).unwrap();
    poll_messages_core(&a.state).unwrap();
    let got = messages(&a);
    let m = got.iter().find(|m| m.body == "画像を送るね").expect("DM が届く");
    assert_eq!(m.peer_hex, b_hex);
    assert_eq!(m.atts, vec![r.clone()]);

    // --- グループ: 招待 → 双方向の発言 → 除去 ---
    let gid = with_client(&a.state, |c| Ok(c.create_group())).unwrap();
    let ghex = hex_encode(&gid);
    invite_to_group_core(&a.state, ghex.clone(), b_hex.clone()).unwrap();
    poll_messages_core(&b.state).unwrap(); // 招待を受け、自分のシードを配る
    poll_messages_core(&a.state).unwrap(); // B のシードを受け取る
    send_group_message_core(&a.state, ghex.clone(), "グループへようこそ".into()).unwrap();
    send_group_message_core(&b.state, ghex.clone(), "よろしく".into()).unwrap();
    poll_messages_core(&b.state).unwrap();
    poll_messages_core(&a.state).unwrap();
    let gb: Vec<String> = b.state.app_data.lock().unwrap().group_messages.iter().map(|m| m.body.clone()).collect();
    let ga: Vec<String> = a.state.app_data.lock().unwrap().group_messages.iter().map(|m| m.body.clone()).collect();
    assert!(gb.contains(&"グループへようこそ".to_string()), "{gb:?}");
    assert!(ga.contains(&"よろしく".to_string()), "{ga:?}");
    groups::remove_member_core(&a.state, &gid, &hex_to_account(&b_hex).unwrap()).unwrap();
    poll_messages_core(&b.state).unwrap();
    assert!(with_client(&b.state, |c| Ok(c.group_ids())).unwrap().is_empty(), "外されたメンバーは状態を捨てる");
    assert!(b.state.app_data.lock().unwrap().notifications.iter().any(|n| n.kind == "group_removed"));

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
    assert!(j.state.app_data.lock().unwrap().contacts.iter().any(|c| c.account_hex == b_hex), "連絡先が写る");
    publish_identity_core(&a.state, None).unwrap();
    publish_identity_core(&j.state, None).unwrap();

    // 相手からの DM は両方の端末に届く。
    send_dm_core(&b.state, a_hex.clone(), "二台とも届く?".into(), None).unwrap();
    poll_messages_core(&a.state).unwrap();
    poll_messages_core(&j.state).unwrap();
    assert!(messages(&a).iter().any(|m| m.body == "二台とも届く?"));
    assert!(messages(&j).iter().any(|m| m.body == "二台とも届く?" && m.peer_hex == b_hex));
    // 自分が送った DM は、別の端末にも自分の発言として写る。
    send_dm_core(&a.state, b_hex.clone(), "A から送信".into(), None).unwrap();
    poll_messages_core(&j.state).unwrap();
    assert!(messages(&j).iter().any(|m| m.body == "A から送信" && m.from_me && m.peer_hex == b_hex));
    poll_messages_core(&b.state).unwrap();
    assert!(messages(&b).iter().any(|m| m.body == "A から送信" && !m.from_me));

    // --- 端末の解除: 解除された端末は以後の公開を拒む ---
    let j_dev = with_client(&j.state, |c| Ok(hex_encode(&c.account().device().device_id()))).unwrap();
    devices::revoke_device_core(&a.state, j_dev).unwrap();
    assert_eq!(publish_identity_core(&j.state, None), Err("device revoked".to_string()));
    assert!(j.state.app_data.lock().unwrap().device_revoked);
    // 解除後、相手は J には暗号化しない(端末リストから外れている)。
    let jobs = discover_peer_devices(&b.state, std::slice::from_ref(&node), &hex_to_account(&a_hex).unwrap(), now()).unwrap();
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
    let pending: Vec<StoredMessage> = messages(&b);
    assert_eq!(pending.len(), 1);
    assert!(pending[0].peer_hex.starts_with("unknown:"), "{}", pending[0].peer_hex);
    // B が A を連絡先に足すと、届いていた DM が A の会話になる。
    add_contact_core(&b.state, &a_hex).unwrap();
    let conv: Vec<StoredMessage> = messages(&b).into_iter().filter(|m| m.peer_hex == a_hex).collect();
    assert_eq!(conv.len(), 1, "{:?}", messages(&b).iter().map(|m| m.peer_hex.clone()).collect::<Vec<_>>());
    assert_eq!(conv[0].body, "はじめまして");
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
    social::send_follow_notice(&a.state, gen_of(&a.state), &hex_to_account(&b_hex).unwrap()).unwrap();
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
    let jobs = discover_peer_devices(&c.state, &nodes, &hex_to_account(&b_hex).unwrap(), now()).unwrap();
    let meta = social::AppMeta { follow: Some(a_hex.clone()), ..Default::default() }.encode();
    let mut blobs = Vec::new();
    with_client(&c.state, |cl| {
        for j in &jobs {
            blobs.push((j.dests.clone(), cl.send_text_with_app(&j.peer, "", meta.clone(), now()).unwrap()));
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
    assert!(!b.state.app_data.lock().unwrap().notifications.iter().any(|n| n.kind == "follow"));
}

/// ノードへの参照つきで手元のノードを立てる(索引の作り直しを確かめるため)。
fn start_node_with_handle() -> (String, std::sync::Arc<std::sync::Mutex<kamelio_delivery::MailboxNode>>) {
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
    let seen = page.posts.iter().find(|p| p.author == a_hex).expect("連絡先でなくても見える");
    assert_eq!(seen.body, "みんなに見せる投稿");
    assert_eq!(seen.key, first_key);
    // 詳細画面から引ける(一時保持に入っている)。
    assert!(b.state.foreign_posts.lock().unwrap().iter().any(|p| p.id == first.id));

    // いいね・リポストは載せない。
    social::react_post_core(&b.state, first_key.clone(), "like".into()).unwrap();
    social::react_post_core(&b.state, first_key.clone(), "repost".into()).unwrap();
    let page = social::public_timeline_core(&a.state, None).unwrap();
    assert_eq!(page.posts.len(), 1, "反応は一覧に出ない");

    // フォローしていない相手(B)の返信も、「みんなの投稿」から見つけて通知にする。
    social::publish_post_core(&b.state, "返信です", vec![format!("{}{first_key}", social::REF_REPLY)]).unwrap();
    social::public_timeline_core(&a.state, None).unwrap();
    assert!(a
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .any(|n| n.kind == "reply" && n.actor_hex == b_hex));
    assert!(a.state.foreign_posts.lock().unwrap().iter().any(|p| p.body == "返信です"));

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
    social::publish_post_core(&b.state, "返信", vec![format!("{}{key}", social::REF_REPLY)]).unwrap();
    social::publish_post_core(&b.state, "引用", vec![format!("{}{key}", social::REF_REPOST)]).unwrap();
    social::publish_post_core(&b.state, "やあ", vec![format!("{}{a_hex}", social::REF_MENTION)]).unwrap();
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
    assert_eq!((counts[0].likes, counts[0].reposts, counts[0].replies), (1, 1, 1));
    social::publish_post_core(&a.state, "今日の #kamelio テスト", Vec::new()).unwrap();
    let hits = social::search_public_core(&b.state, "#KAMELIO", None).unwrap();
    assert_eq!(hits.posts.len(), 1);
    assert!(social::search_public_core(&b.state, "#ない", None).unwrap().posts.is_empty());

    // つながらないときに確定した返信は待ち行列に残り、つながってから配られて通知も届く。
    let saved_nodes = std::mem::replace(&mut b.state.app_data.lock().unwrap().nodes, vec!["127.0.0.1:1".into()]);
    let late = social::publish_post_with(&b.state, "あとで届く返信", vec![format!("{}{key}", social::REF_REPLY)], None, None, &[])
        .unwrap();
    assert!(!late.distributed);
    assert_eq!(b.state.app_data.lock().unwrap().pending_posts.len(), 1);
    b.state.app_data.lock().unwrap().nodes = saved_nodes;
    social::flush_pending_posts(&b.state);
    assert!(b.state.app_data.lock().unwrap().pending_posts.is_empty());
    poll_messages_core(&a.state).unwrap();
    assert!(
        a.state.app_data.lock().unwrap().notifications.iter().any(|n| n.kind == "reply" && n.text == "あとで届く返信"),
        "後から配った返信の通知が届く"
    );
    // 通知を送れなかった相手(端末情報が見つからない)は待ち行列に残り、間隔を空けて試し直す。
    let ghost = "77".repeat(32);
    let m = social::publish_post_core(&b.state, "@ghost", vec![format!("{}{ghost}", social::REF_MENTION)]).unwrap();
    {
        let d = b.state.app_data.lock().unwrap();
        assert_eq!(d.pending_posts.len(), 1);
        let p = &d.pending_posts[0];
        assert_eq!((p.key.as_str(), p.placed, p.targets.clone()), (social::cached_key(&m).as_str(), true, vec![ghost.clone()]));
    }
    social::flush_pending_posts(&b.state); // まだ試し直しの時刻ではない
    assert_eq!(b.state.app_data.lock().unwrap().pending_posts.len(), 1);
    b.state.app_data.lock().unwrap().pending_posts.clear();

    // フォローとその解除。
    add_contact_core(&b.state, &a_hex).unwrap();
    social::send_follow_notice(&b.state, gen_of(&b.state), &hex_to_account(&a_hex).unwrap()).unwrap();
    poll_messages_core(&a.state).unwrap();
    assert_eq!(a.state.app_data.lock().unwrap().followers.len(), 1);
    social::send_unfollow_notice(&b.state, gen_of(&b.state), &hex_to_account(&a_hex).unwrap()).unwrap();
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
    social::send_follow_notice(&b.state, gen_of(&b.state), &hex_to_account(&a_hex).unwrap()).unwrap();
    poll_messages_core(&a.state).unwrap();
    {
        let d = a.state.app_data.lock().unwrap();
        assert_eq!(d.followers.len(), 1, "偽の名乗りが本物のフォローを止めない");
        assert!(d.pending_claims.is_empty(), "置き換えられた名乗りは外れる: {:?}", d.pending_claims.len());
    }
    social::send_unfollow_notice(&b.state, gen_of(&b.state), &hex_to_account(&a_hex).unwrap()).unwrap();
    poll_messages_core(&a.state).unwrap();
    assert!(a.state.app_data.lock().unwrap().followers.is_empty());

    // 削除: B(フォロー中)のタイムラインから消え、ノードの中身も置き換わる。
    fetch_timeline_core(&b.state).unwrap();
    assert!(social::timeline_view(&b.state, &b_hex).unwrap().iter().any(|p| p.key == key));
    // 削除の時点でつながっていないノードが持つ元の投稿(後で印に置き換わることを確かめる)。
    let original = {
        let k = social::parse_post_key(&key).unwrap();
        let nk = kamelio_client::social::post_key(&k.author, &k.device, k.key_seq);
        let (_, bytes) = handle.lock().unwrap().objects.get(kamelio_net::protocol::objkind::POST, &nk, now()).unwrap();
        (nk, bytes)
    };
    extras::delete_post_core(&a.state, key.clone()).unwrap();
    fetch_timeline_core(&b.state).unwrap();
    assert!(!social::timeline_view(&b.state, &b_hex).unwrap().iter().any(|p| p.key == key));
    assert!(!social::timeline_view(&a.state, &a_hex).unwrap().iter().any(|p| p.key == key));
    let page = social::public_timeline_core(&b.state, None).unwrap();
    assert!(page.posts.iter().all(|p| p.key != key), "削除した投稿は一覧に出ない");
    {
        let k = social::parse_post_key(&key).unwrap();
        let nk = kamelio_client::social::post_key(&k.author, &k.device, k.key_seq);
        let mut n = handle.lock().unwrap();
        let (ver, obj) = n.objects.get(kamelio_net::protocol::objkind::POST, &nk, now()).unwrap();
        assert_eq!((ver, obj.as_slice()), (2, extras::DELETED_MARKER));
    }
    // 削除した投稿は期限延長で置き直さない(置き直そうとして失敗にもならない)。
    // 削除の時点でつながらなかったノードにも、延長の機会に削除の印が届く。
    let (node2, handle2) = start_node_with_handle();
    handle2
        .lock()
        .unwrap()
        .objects
        .put(kamelio_net::protocol::objkind::POST, &original.0, 1, original.1.clone(), now() + 86400, now())
        .unwrap();
    // 身元(ルート鍵・端末リスト)は識別情報の定期的な出し直しで届いている(ノードは削除の投稿を
    // 確かめてからでないと削除の印を受け付けない)。
    {
        let acc = hex_to_account(&a_hex).unwrap();
        let mut n1 = handle.lock().unwrap();
        let mut n2 = handle2.lock().unwrap();
        for kind in [kamelio_net::protocol::objkind::ROOT_KEY, kamelio_net::protocol::objkind::DEVICE_LIST] {
            let (v, b) = n1.objects.get(kind, &acc, now()).unwrap();
            n2.objects.put(kind, &acc, v, b, now() + 86400, now()).unwrap();
        }
    }
    a.state.app_data.lock().unwrap().nodes.push(node2.clone());
    refresh_own_posts(&a.state).unwrap();
    {
        let mut n2 = handle2.lock().unwrap();
        let (ver, obj) = n2.objects.get(kamelio_net::protocol::objkind::POST, &original.0, now()).unwrap();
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
        let ext = Client::fetch_profile_ext(&mut conn, &acc, &root).unwrap().unwrap();
        // 他人の投稿は固定として扱わない。
        assert!(extras::sanitize_ext(&b_hex, &ext.header_ref, &ext.pinned).1.is_empty());
        extras::sanitize_ext(&a_hex, &ext.header_ref, &ext.pinned).1
    };
    assert_eq!(node_pin(), pkey);
    // 削除した投稿は固定できない。
    assert_eq!(
        extras::pin_post_core(&a.state, &key, None),
        Err("削除した投稿は固定できません".to_string())
    );
    // 固定が別の投稿なら、削除した投稿の「固定を外す」はそのまま残す。
    extras::publish_profile_ext_with(&a.state, Some(extras::ExtChange::Unpin(key.clone())), None, None).unwrap();
    // 操作を始めた後にアカウントが切り替わっていたら、拡張も投稿も出さない(別のアカウントの
    // 署名で元のアカウントの投稿キーを出すと結びつきが分かる)。
    let stale = gen_of(&a.state).wrapping_sub(1);
    assert_eq!(
        extras::publish_profile_ext_with(&a.state, Some(extras::ExtChange::Unpin(key.clone())), None, Some(stale)),
        Err(social::ACCOUNT_SWITCHED.to_string())
    );
    let seq_before = a.state.client.lock().unwrap().as_ref().unwrap().feed_sequence().0;
    assert_eq!(
        social::publish_post_with(&a.state, "x", vec![], None, Some(stale), &[]).err(),
        Some(social::ACCOUNT_SWITCHED.to_string())
    );
    assert_eq!(a.state.client.lock().unwrap().as_ref().unwrap().feed_sequence().0, seq_before);
    assert_eq!(node_pin(), pkey);
    assert_eq!(a.state.app_data.lock().unwrap().pinned_post, pkey);
    // 固定中の投稿を削除すると、手元とノードの両方で固定が外れる。
    extras::delete_post_core(&a.state, pkey.clone()).unwrap();
    assert!(a.state.app_data.lock().unwrap().pinned_post.is_empty());
    assert!(node_pin().is_empty());
}
