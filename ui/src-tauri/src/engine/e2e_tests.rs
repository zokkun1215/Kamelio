// エンジンの結合テスト: 手元で立てたノードに対して、2〜3 台の端末(AppState)で
// 投稿の拡張・添付・通知・DM・グループ・端末リンク・端末の解除を通しで確かめる。
// 公式ノードには接続しない(テストでは公式シードを使わない)。

use super::*;
use crate::AppState;
use kamelio_net::NodeClient;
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
            bio: Some(format!("{name} の自己紹介")),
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

/// テスト用の正しい端末鍵ペアから名簿エントリを作る(device_id は鍵由来)。
fn synthetic_member(account: [u8; 32]) -> kamelio_client::MemberEntry {
    let keys = kamelio_core::keys::DeviceKeys::generate(now());
    kamelio_client::MemberEntry {
        account,
        device: keys.device_id(),
        device_vk: keys.verifying_key().to_bytes(),
    }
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

fn read_receipt_test_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// A のアカウントを新しい端末 J にリンクする(検証コードの確認まで済ませる)。
fn link_device_account(a: &Dev, j: &Dev) {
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
    assert!(!codes.0.is_empty());
    assert_eq!(codes.0, codes.1);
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
    publish_identity_core(&a.state, None).unwrap();
    publish_identity_core(&j.state, None).unwrap();
}

/// A のアカウントを新しい端末 J にリンクする(検証コード確認〜参加完了まで。
/// どちらの端末も公開はしない)。
fn link_device_confirm_only(a: &Dev, j: &Dev) {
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
    assert!(!codes.0.is_empty());
    assert_eq!(codes.0, codes.1);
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
}

/// 中間者が端末情報の暗号鍵(ikx/pq)だけを差し替えたリンクは、検証コードが
/// 一致していても新しい端末の側で拒否される。差し替えを通すと、承認は有効なまま
/// 連絡先がこの端末宛ての暗号を攻撃者の鍵で始める(DM が読まれる)。
#[test]
fn e2e_link_with_substituted_encryption_keys_is_rejected() {
    let node = start_node();
    let a = device("la", &node);
    let j = device("lj", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _ = a_hex;
    let code = devices::link_join_start_core(&j.state).unwrap();
    devices::link_accept_start_core(&a.state, code).unwrap();
    let mut verified = false;
    for _ in 0..20 {
        let js = devices::link_join_poll_core(&j.state).unwrap();
        let as_ = devices::link_accept_poll_core(&a.state).unwrap();
        if js.phase == "verify" && as_.phase == "verify" {
            assert_eq!(js.code, as_.code);
            verified = true;
            break;
        }
    }
    assert!(verified);
    // 中間者のなりすまし結果を再現する: 承認側が受け取った暗号鍵を攻撃者のものに
    // 差し替える(検証コードは署名鍵だけを束縛するので、両画面の一致は変わらない)。
    {
        let mut g = a.state.link_accept.lock().unwrap();
        let st = g.as_mut().unwrap();
        st.ikx = [7u8; 32];
        st.pq = vec![9u8; kamelio_crypto::mlkem::EK_LEN];
    }
    devices::link_accept_confirm_core(&a.state).unwrap();
    let mut ready = false;
    for _ in 0..20 {
        if devices::link_join_poll_core(&j.state).unwrap().phase == "ready" {
            ready = true;
            break;
        }
    }
    assert!(ready, "転送自体は届く(暗号チャネルは正しい)");
    // 仕上げで拒否される(以前は差し替えを検出できずアカウントが作られた)。
    let err = devices::link_join_finish_core(&j.state, PASSWORD.into())
        .expect_err("差し替えられた承認は拒否される");
    assert_eq!(err, "bad link");
    // アカウントは作られていない。
    assert!(j.state.client.lock().unwrap().is_none());
}

/// 片方の端末でのプロフィール編集が、もう片方の端末の自動再公開で巻き戻らない。
/// 以前は自動再公開が常に手元の古い表示名で出し直し、編集が消えた。
#[test]
fn e2e_profile_edit_survives_other_devices_republish() {
    let node = start_node();
    let a = device("pa", &node);
    let b = device("pb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    link_device_account(&a, &b);

    // A で表示名を編集して公開する。
    publish_identity_core(
        &a.state,
        Some(ProfileInput {
            name: "Alice 2".into(),
            bio: Some("新しい自己紹介".into()),
            avatar: None,
        }),
    )
    .unwrap();

    // B が自動再公開する(入力なし = 手元の値の出し直し)。
    publish_identity_core(&b.state, None).unwrap();

    // ノード上のプロフィールは A の編集を保っている(巻き戻らない)。
    let acc = hex_to_account(&a_hex).unwrap();
    let (v, raw) = {
        let mut conn = kamelio_net::NodeClient::connect(&node).unwrap();
        conn.get_object(kamelio_net::protocol::objkind::PROFILE, &acc)
            .unwrap()
            .expect("プロフィールがある")
    };
    let _ = v;
    let prof = kamelio_core::objects::SignedObject::<kamelio_core::objects::Profile>::decode_envelope(&raw)
        .unwrap();
    assert_eq!(prof.payload.display_name, "Alice 2", "編集が巻き戻らない");
    assert_eq!(prof.payload.bio, "新しい自己紹介");
    // B の手元の状態も新しい編集に揃う。
    let d = b.state.app_data.lock().unwrap();
    assert_eq!(d.profile_name, "Alice 2");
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

/// 大きな「PNG」(マジック + ごみ)を作る。断片が応答のバイト予算(1.5 MiB)に
/// 収まりきらない大きさにして、同じノードへの聞き直しが起きることを確かめられるようにする。
fn big_png(bytes: usize) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    v.extend((0..bytes as u32).map(|i| (i * 7 + 3) as u8));
    v
}

#[test]
fn e2e_media_batch_multi_round_and_multi_image() {
    let node = start_node();
    let a = device("mba", &node);
    let b = device("mbb", &node);
    let _a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");

    // 2 MiB の画像は 200 KiB の断片で 10 個を超える。応答のバイト予算(1.5 MiB)には
    // 6〜7 個しか載らないので、単一ノードでは聞き直しなしには全部取れない。
    let big = big_png(2 * 1024 * 1024);
    let r_big = media::upload_media_core(
        &a.state,
        format!("data:image/png;base64,{}", media::b64_encode(&big)),
    )
    .unwrap();
    // 小さい画像を 2 つ(画像をまたいだバッチ化の確認用)。
    let small1 = png();
    let small2 = png();
    let r1 = media::upload_media_core(
        &a.state,
        format!("data:image/png;base64,{}", media::b64_encode(&small1)),
    )
    .unwrap();
    let r2 = media::upload_media_core(
        &a.state,
        format!("data:image/png;base64,{}", media::b64_encode(&small2)),
    )
    .unwrap();

    // 別端末から 3 枚(+在しない参照 1 つ)をまとめて取る。
    let bogus = format!(
        "km1|image/png|10|1|{}|{}|{}",
        "aa".repeat(32),
        "bb".repeat(32),
        "cc".repeat(32)
    );
    let refs = vec![
        r_big.clone(),
        r1.clone(),
        r2.clone(),
        bogus.clone(),
        r1.clone(), // 重複は 1 件にまとまる
    ];
    let metas = media::fetch_media_into_cache(&b.state, &refs);
    assert_eq!(metas.len(), 4, "重複はまとまる: {metas:?}");
    let by_ref: std::collections::HashMap<_, _> =
        metas.iter().map(|m| (m.r.clone(), m)).collect();
    assert!(by_ref[&r_big].ok, "大きな画像: {}", by_ref[&r_big].error);
    assert!(by_ref[&r1].ok);
    assert!(by_ref[&r2].ok);
    assert!(!by_ref[&bogus].ok);

    // 平文が元と一致する(断片の聞き直しで欠け・順序違いがないこと)。
    let (_, big_back) = media::take_media_blob_core(&b.state, &r_big).expect("big in cache");
    assert_eq!(big_back, big);
    let (_, small1_back) = media::take_media_blob_core(&b.state, &r1).expect("small1 in cache");
    assert_eq!(small1_back, small1);
    let (_, small2_back) = media::take_media_blob_core(&b.state, &r2).expect("small2 in cache");
    assert_eq!(small2_back, small2);

    // 2 回目はキャッシュに当たる(種類だけ返り、ネットワークを使わない)。
    let metas2 = media::fetch_media_into_cache(&b.state, std::slice::from_ref(&r_big));
    assert!(metas2[0].ok);
    assert_eq!(metas2[0].mime, "image/png");
}

/// 最大サイズ(12 MiB)の添付 6 件は断片の暗号文が 64 MiB のバッチ予算を超えるが、
/// 複数バッチへ分割してすべて取得できること(後ろの正当な参照を "batch too large" で
/// 落とさない)。壊れた形式の参照は従来どおり構造検査で拒否する。
#[test]
fn e2e_media_batch_splits_large_refs_across_budget_chunks() {
    let node = start_node();
    let a = device("mbiga", &node);
    let b = device("mbigb", &node);
    let _a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");

    let mut refs: Vec<String> = Vec::new();
    for i in 0..6u8 {
        // ちょうど MAX_MEDIA_BYTES の有効な PNG(マーカーバイトで内容を変えて
        // 参照が重複しないようにする)。
        let mut img = big_png(media::MAX_MEDIA_BYTES - 8);
        assert_eq!(img.len(), media::MAX_MEDIA_BYTES);
        img[8] = i;
        let r = media::upload_media_core(
            &a.state,
            format!("data:image/png;base64,{}", media::b64_encode(&img)),
        )
        .unwrap();
        refs.push(r);
    }
    // 構造的に拒否される参照(平文長が上限超え)を混ぜても、正当な参照は落ちない。
    let crafted = format!(
        "km1|image/png|{}|1|{}|{}|{}",
        media::MAX_MEDIA_BYTES + 1,
        "aa".repeat(32),
        "bb".repeat(32),
        "cc".repeat(32)
    );
    refs.push(crafted.clone());

    let metas = media::fetch_media_into_cache(&b.state, &refs);
    assert_eq!(metas.len(), refs.len(), "重複なし・入力順");
    let failed: Vec<(usize, &str)> = metas
        .iter()
        .take(6)
        .enumerate()
        .filter(|(_, m)| !m.ok)
        .map(|(i, m)| (i, m.error.as_str()))
        .collect();
    assert!(failed.is_empty(), "最大サイズ添付 6 件すべて取得できる: {failed:?}");
    for (i, m) in metas.iter().take(6).enumerate() {
        assert_eq!(m.r, refs[i], "入力の順序を保つ");
    }
    assert_eq!(metas[6].r, crafted);
    assert_eq!(metas[6].error, "bad media ref");

    // ok の参照はすべて、キャッシュ上限(48 MiB)を超えるバッチでも取り出せる
    // (途中の平文が後続の挿入で追い出されない)。平文が元の内容と一致する。
    for (i, r) in refs.iter().take(6).enumerate() {
        let (mime, bytes) = media::take_media_blob_remove_core(&b.state, r)
            .unwrap_or_else(|| panic!("ok ref {i} must be drainable after batch"));
        assert_eq!(mime, "image/png");
        assert_eq!(bytes.len(), media::MAX_MEDIA_BYTES);
        assert_eq!(bytes[8], i as u8, "復号結果の中身が元の参照と一致する");
    }
}

/// 目録の断片数・断片サイズ・バッチ全体の断片量を構造的に検査し、
/// 断片を取りに行く前(または巨大な連結の前)に拒否する。
#[test]
fn e2e_media_batch_rejects_crafted_manifests_before_allocating() {
    const PIECE_LEN: usize = 200 * 1024;
    const MAX_MEDIA_BYTES: usize = 12 * 1024 * 1024;
    const MAX_PIECES: usize = MAX_MEDIA_BYTES / PIECE_LEN + 4;
    let node = start_node();
    let a = device("media-manifest", &node);
    create_account(&a, &node, "Alice");
    let put_att = |bytes: &[u8]| -> String {
        let hash = kamelio_crypto::hash::sha256(bytes);
        let mut conn = NodeClient::connect(&node).unwrap();
        conn.put_object(
            kamelio_net::protocol::objkind::ATTACHMENT,
            &hash,
            1,
            bytes,
            now() + 3600,
        )
        .unwrap();
        hex_encode(&hash)
    };
    let media_ref = |len: u64, chunks: u32, index_hex: &str| {
        format!(
            "km1|image/png|{len}|{chunks}|{index_hex}|{}|{}",
            "11".repeat(32),
            "22".repeat(32)
        )
    };

    // 1) 平文長 10 / 1 チャンクなら暗号文は 42 バイト=断片 1 個なのに、目録が 2 個。
    let mismatch_index = put_att(&[0u8; 64]);
    let mismatch_ref = media_ref(10, 1, &mismatch_index);

    // 2) 断片数の上限超え(目録 MAX_PIECES+1 個)。
    let too_many_index = put_att(&vec![0u8; (MAX_PIECES + 1) * 32]);
    let too_many_ref = media_ref(10, 1, &too_many_index);

    // 3) 断片数は一致するが、先頭断片が PIECE_LEN でない(最終断片でもない)。
    //    平文 300_000 バイト / 5 チャンク => 暗号文 300_112 バイト => 断片 2 個。
    let short_piece = vec![0xABu8; 100];
    let short_hash = hex_decode(&put_att(&short_piece)).unwrap();
    let mut bad_index = Vec::new();
    bad_index.extend_from_slice(&short_hash);
    bad_index.extend_from_slice(&[0x99u8; 32]);
    let bad_piece_index = put_att(&bad_index);
    let bad_piece_ref = media_ref(300_000, 5, &bad_piece_index);

    // 4) バッチ全体で 64 MiB を超える参照群(各 12 MiB = 断片 62 個)。6 件目を含む分は
    //    別バッチに分割して処理される(ここでは断片を置いていないので media not found)。
    let big_len = MAX_MEDIA_BYTES as u64;
    let big_chunks = MAX_MEDIA_BYTES.div_ceil(kamelio_core::attachment::CHUNK_SIZE) as u32;
    let mut big_refs = Vec::new();
    for i in 0..6u8 {
        let mut index = vec![0u8; 62 * 32];
        index[0] = i;
        let index_hex = put_att(&index);
        big_refs.push(media_ref(big_len, big_chunks, &index_hex));
    }

    let mut refs = vec![
        mismatch_ref.clone(),
        too_many_ref.clone(),
        bad_piece_ref.clone(),
    ];
    refs.extend(big_refs.iter().cloned());
    let metas = media::fetch_media_into_cache(&a.state, &refs);
    let by_ref: std::collections::HashMap<_, _> =
        metas.iter().map(|m| (m.r.clone(), m)).collect();
    assert_eq!(
        by_ref[&mismatch_ref].error, "bad media index",
        "断片数が平文長・チャンク数と合わない目録は断片取得前に拒否する"
    );
    assert_eq!(
        by_ref[&too_many_ref].error, "bad media index",
        "MAX_PIECES を超える目録は拒否する"
    );
    assert_eq!(
        by_ref[&bad_piece_ref].error, "bad media",
        "最終断片以外の短い断片は拒否する"
    );
    for r in &big_refs {
        assert_eq!(
            by_ref[r].error, "media not found",
            "64 MiB を超える分も別バッチで断片取得まで進む(断片は置いていない)"
        );
    }
}

#[test]
fn e2e_media_batch_retry_past_invalid_content() {
    // 検証落ちの断片だけが応答に載るラウンドでも、「無い」と確定した分は進展と
    // みなして聞き直しを続けることの回帰。早期に打ち切ると、応答予算の先頭を
    // 壊れた断片が埋めたとき後ろの有効な断片まで取りこぼす(単一ノードで永久に欠ける)。
    let (node, handle) = start_node_with_handle();
    let a = device("mra", &node);
    let b = device("mrb", &node);
    let _a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");

    // 悪い画像: 応答予算(1.5 MiB ≈ 200 KiB × 7)を埋められるよう、断片が多いサイズ。
    let evil_img = big_png(2 * 1024 * 1024);
    let r_evil = media::upload_media_core(
        &a.state,
        format!("data:image/png;base64,{}", media::b64_encode(&evil_img)),
    )
    .unwrap();
    // ノード上の添付オブジェクトの中身を、キーに合わないバイト列にすり替える
    // (ハッシュ照合に落ちる壊れた配信)。目録だけは正しいまま残す — 目録まで
    // 壊すと断片が要求されず、この確かめたい状況(壊れた断片だけが応答に載る)にならない。
    let index_hex = r_evil.split('|').nth(4).unwrap().to_owned();
    let index_key: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&index_hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    {
        let mut n = handle.lock().unwrap();
        let keys: Vec<Vec<u8>> = n
            .objects
            .list(kamelio_net::protocol::objkind::ATTACHMENT, &[], now())
            .iter()
            .map(|(k, _)| k.clone())
            .filter(|k| *k != index_key)
            .collect();
        assert!(keys.len() >= 8, "予算を埋められるだけの断片がある: {}", keys.len());
        for k in keys {
            let (v, obj) = n
                .objects
                .get(kamelio_net::protocol::objkind::ATTACHMENT, &k, now())
                .unwrap();
            let mut bad = obj;
            // 内容アドレスの照合に必ず落ちるよう先頭を潰す(長さはそのまま)。
            bad[0] ^= 0xff;
            n.objects
                .put(kamelio_net::protocol::objkind::ATTACHMENT, &k, v + 1, bad, now() + 86400, now())
                .unwrap();
        }
    }
    // 良い画像: 断片のキー順で後ろに並ぶ(画像ごとに連続するので)。
    let good_img = png();
    let r_good = media::upload_media_core(
        &a.state,
        format!("data:image/png;base64,{}", media::b64_encode(&good_img)),
    )
    .unwrap();

    let metas = media::fetch_media_into_cache(&b.state, &[r_evil.clone(), r_good.clone()]);
    let by_ref: std::collections::HashMap<_, _> = metas.iter().map(|m| (m.r.clone(), m)).collect();
    // 悪い画像は壊れた配信なので取れないが、良い画像はその後ろで取りこぼされない。
    assert!(!by_ref[&r_evil].ok, "壊れた配信は採用しない");
    assert!(
        by_ref[&r_good].ok,
        "検証落ちの先頭に遮られても有効な断片は取れる: {}",
        by_ref[&r_good].error
    );
    let (_, good_back) = media::take_media_blob_core(&b.state, &r_good).expect("good in cache");
    assert_eq!(good_back, good_img);
}

#[test]
fn e2e_posts_raw_batch_budget_truncation_is_incomplete() {
    // 応答バジェット(1.5 MiB)で省略されたキーは「無い」ではなく確かめられなかった
    // ものとして incomplete に載ることの回帰。載らないと呼び出し側が従来経路で
    // 確かめ直さず、大きい投稿の後ろに並んだ正当な投稿が単一ノードで黙って欠ける。
    let (node, handle) = start_node_with_handle();
    let a = device("prb", &node);
    let _a_hex = create_account(&a, &node, "Alice");

    // 200 KiB のオブジェクトを 10 件、POST 種で置く(7 件で予算 1.4 MiB、
    // 8 件目は 1.6 MiB になり収まらないので応答は 7 件で打ち切られる)。
    let mut keys: Vec<Vec<u8>> = Vec::new();
    {
        let mut n = handle.lock().unwrap();
        for i in 0..10u8 {
            let mut key = vec![0x50u8; 56];
            key[55] = i;
            key[0] = i; // 内容と対応づけるための印(検証はしないので形だけ)
            let bytes = vec![i; 200 * 1024];
            n.objects
                .put(kamelio_net::protocol::objkind::POST, &key, 1, bytes, now() + 86400, now())
                .unwrap();
            keys.push(key);
        }
    }

    let out_route = NetRoute::capture(&a.state).unwrap();
    let nodes = [node.clone()];
    let mut conns = NodeConns::new(&a.state, &nodes, out_route);
    let (out, incomplete) = conns.fetch_posts_raw_batch(&keys);
    // 200 KiB × 7 = 1.4 MiB は収まるが 8 件目(1.6 MiB)はバジェット 1.5 MiB を超えるので
    // 応答は 7 件で打ち切られる(サーバのバジェット計上は本文だけ)。
    assert_eq!(out.len(), 7, "予算いっぱいまで返り残りは省略");
    assert!(
        incomplete,
        "省略分は incomplete(呼び出し側が従来経路で確かめ直す)"
    );

    // 予算に収まる少数なら incomplete は立たない。
    let mut conns = NodeConns::new(&a.state, &nodes, out_route);
    let few: Vec<Vec<u8>> = keys.iter().take(3).cloned().collect();
    let (out, incomplete) = conns.fetch_posts_raw_batch(&few);
    assert_eq!(out.len(), 3);
    assert!(!incomplete, "収まる分は incomplete にならない");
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
        vec![
            format!("{}{r}", social::REF_ATT),
            format!("{}0:夕焼けの海", social::REF_ALT),
        ],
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
    assert_eq!(p.alt_texts, vec!["夕焼けの海".to_string()]);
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
        NetRoute::capture(&b.state).unwrap(),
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
    let jobs = discover_peer_devices(
        &c.state,
        &nodes,
        &hex_to_account(&b_hex).unwrap(),
        now(),
        NetRoute::capture(&c.state).unwrap(),
    )
    .unwrap();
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
    crate::persist_vault(&c.state).unwrap();
    let route = NetRoute::capture(&c.state).unwrap();
    for (d, bl) in &blobs {
        deposit_to_dests(&c.state, d, bl, now() + 3600, route);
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
    assert_eq!(seen.author_name, "Alice", "バッチ取得したプロフィールの表示名が入る");
    // 詳細画面から引ける(一時保持に入っている)。
    assert!(b
        .state
        .foreign_posts
        .lock()
        .unwrap()
        .iter()
        .any(|p| p.id == first.id));

    // いいねは載せないが、リポストは載る(リポストした人が掲載を選んでいる)。
    social::react_post_core(&b.state, first_key.clone(), "like".into()).unwrap();
    social::react_post_core(&b.state, first_key.clone(), "repost".into()).unwrap();
    let page = social::public_timeline_core(&a.state, None).unwrap();
    assert_eq!(page.posts.len(), 2, "いいねは出ないがリポストは出る");
    let repost = page
        .posts
        .iter()
        .find(|p| p.author == b_hex && p.repost_of.as_deref() == Some(first_key.as_str()))
        .expect("リポストが一覧に出る");
    assert_eq!(repost.body, "");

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
        assert_eq!(n.list_recent(None, now()).len(), 3);
    }
    // ブロックした相手の投稿は出さない。
    with_app_data(&b.state, |d| d.blocked.push(a_hex.clone())).unwrap();
    let page = social::public_timeline_core(&b.state, None).unwrap();
    assert!(page.posts.iter().all(|p| p.author != a_hex));
}

/// 先頭の実効ノードが空(新しいノード)でも、他のノードに掲載投稿があれば「みんなの投稿」に
/// 表示される。複数ノードに別々の投稿があれば統合され、ノード順を変えても同じ集合になる。
/// すべて空なら supported=true の空ページになる。
#[test]
fn e2e_public_timeline_falls_back_from_empty_node() {
    let (empty, _empty_handle) = start_node_with_handle();
    let (populated, _populated_handle) = start_node_with_handle();
    let a = device("pfa", &populated);
    let b = device("pfb", &populated);
    let _ = create_account(&a, &populated, "Alice");
    let _ = create_account(&b, &populated, "Bob");
    let post = social::publish_post_core(&a.state, "別ノードの投稿", Vec::new()).unwrap();
    let key = social::cached_key(&post);

    // 空のノードが手動設定の先頭、投稿のあるノードが2番目。
    with_app_data(&b.state, |d| {
        d.nodes = vec![empty.clone(), populated.clone()];
    })
    .unwrap();
    let page = social::public_timeline_core(&b.state, None).unwrap();
    assert!(page.supported);
    assert!(page
        .posts
        .iter()
        .any(|p| p.key == key && p.body == "別ノードの投稿"));

    // 2 台のノードに別々の投稿があり、空のノードも混ざっていても、順序に関係なく両方見える。
    let other = device("pfo", &empty);
    let _ = create_account(&other, &empty, "Other");
    let other_post = social::publish_post_core(&other.state, "空だったノードの投稿", Vec::new()).unwrap();
    let other_key = social::cached_key(&other_post);
    with_app_data(&b.state, |d| {
        d.nodes = vec![empty.clone(), populated.clone()];
    })
    .unwrap();
    let page_ab = social::public_timeline_core(&b.state, None).unwrap();
    assert_eq!(page_ab.posts.len(), 2);
    assert!(page_ab.posts.iter().any(|p| p.key == key));
    assert!(page_ab.posts.iter().any(|p| p.key == other_key));
    with_app_data(&b.state, |d| {
        d.nodes = vec![populated.clone(), empty.clone()];
    })
    .unwrap();
    let page_ba = social::public_timeline_core(&b.state, None).unwrap();
    let set = |p: &social::PublicPage| {
        let mut v: Vec<String> = p.posts.iter().map(|x| x.key.clone()).collect();
        v.sort();
        v
    };
    assert_eq!(set(&page_ab), set(&page_ba), "ノード順で投稿が変わらない");

    // 空のノードだけの環境でもエラーにせず空のページを返す。
    let (vacant, _vacant_handle) = start_node_with_handle();
    let c = device("pfc", &vacant);
    let _ = create_account(&c, &vacant, "Carol");
    let page = social::public_timeline_core(&c.state, None).unwrap();
    assert!(page.supported);
    assert!(page.posts.is_empty());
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
        // 手元の集計でも、引用は元の投稿のリポスト数に入らない。
        assert_eq!(info.repost_count, 0, "引用はリポスト数に入らない");
        // 連絡先でない相手の名前も出る(通知で確かめたときにプロフィールを読む)。
        assert_eq!(social::identity_of(&d, &b_hex, &a_hex).0, "Bob");
    }
    // ノードの反応の数(誰の手元にも無い反応も数える)と、本文の検索。
    // 引用リポストは元の投稿のリポスト数に入らない(批判の引用で数が増えるのは誤り)。
    let counts = social::reaction_counts_core(&b.state, std::slice::from_ref(&key)).unwrap();
    assert_eq!(
        (counts[0].likes, counts[0].reposts, counts[0].replies),
        (1, 0, 1),
        "引用はリポスト数に入らない"
    );
    // 本文の無い素のリポストは従来どおり数える。
    social::react_post_core(&b.state, key.clone(), "repost".into()).unwrap();
    let counts = social::reaction_counts_core(&b.state, std::slice::from_ref(&key)).unwrap();
    assert_eq!(
        (counts[0].likes, counts[0].reposts, counts[0].replies),
        (1, 1, 1),
        "素のリポストは数える"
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

/// 承認済み隔離招待の一括有効化は 1 グループずつ独立にコミットする。
/// 容量超過で失敗するグループ(D と同じ作成者の枠が埋まっている)があっても、
/// 成功できるグループは有効化・シード予約・永続化され、失敗分は承認待ちに残る。
#[test]
fn e2e_pending_invite_activation_commits_successes_and_keeps_failed_pending() {
    let node = start_node();
    let b = device("gpact", &node);
    let _b_hex = create_account(&b, &node, "Bobi");
    let alice = kamelio_core::account::Account::create(now()).unwrap().account;
    let carol = kamelio_core::account::Account::create(now()).unwrap().account;
    let alice_id = alice.account_id();
    let carol_id = carol.account_id();
    let peer_of = |c: &mut Client| -> kamelio_client::PeerDevice {
        let bundle = c.issue_bundle(1, 1000, 99999).unwrap();
        kamelio_client::PeerDevice {
            account: c.account().account_id(),
            device_id: c.account().device().device_id(),
            ikx_public: c.account().device().ikx_secret().public_key(),
            bundle,
        }
    };
    let (a_gids, c_gids, active_a) = with_client(&b.state, |victim| {
        use kamelio_client::group::GroupSession;
        let mut a_gids: Vec<[u8; 32]> = Vec::new();
        // 未関連付けの成り済まし装置 2 台から、同じ作成者(alice)名義の招待を 4 件承認。
        for _ in 0..2 {
            victim.ensure_prekey_stock(20, 20).unwrap();
            let victim_peer = peer_of(victim);
            let mut attacker = Client::new(
                kamelio_core::account::Account::create(now()).unwrap().account,
                5,
                5,
            );
            let blob = attacker.send_text(&victim_peer, "hi", 1500).unwrap();
            let events = victim.receive(&blob, 1501).unwrap();
            let peer_key = events[0].peer_key;
            for _ in 0..2 {
                let mut gs = GroupSession::create(
                    alice_id,
                    attacker.account().device().device_id(),
                    &attacker.account().device().verifying_key().to_bytes(),
                );
                gs.add_member(victim.member_entry()).unwrap();
                let invite = gs
                    .distribution_for_self()
                    .encode_signed(attacker.account().device().signing_key())
                    .unwrap();
                let gid = match victim.handle_group_control_for_session(&peer_key, &invite) {
                    kamelio_client::GroupEvent::Invited { group_id, .. } => group_id,
                    other => panic!("invite failed: {other:?}"),
                };
                assert!(victim.accept_group_invite_quarantined(&gid).unwrap());
                a_gids.push(gid);
            }
        }
        // その後で本物の alice から関連付け済み招待が届き、通常の 1 件が有効になる。
        let mut alice_gs = GroupSession::create(
            alice_id,
            alice.device().device_id(),
            &alice.device().verifying_key().to_bytes(),
        );
        alice_gs.add_member(victim.member_entry()).unwrap();
        let signed = alice_gs
            .distribution_for_self()
            .encode_signed(alice.device().signing_key())
            .unwrap();
        let active_a = match victim.handle_group_control(
            &signed,
            &alice_id,
            &alice.device().verifying_key(),
        ) {
            kamelio_client::GroupEvent::Invited { group_id, .. } => group_id,
            other => panic!("active invite failed: {other:?}"),
        };
        assert!(!victim.group_is_quarantined(&active_a));
        // 別の作成者(carol)の承認済み隔離招待も 1 件用意する(こちらは成功する)。
        victim.ensure_prekey_stock(20, 20).unwrap();
        let victim_peer = peer_of(victim);
        let mut attacker = Client::new(
            kamelio_core::account::Account::create(now()).unwrap().account,
            5,
            5,
        );
        let blob = attacker.send_text(&victim_peer, "hi2", 1502).unwrap();
        let events = victim.receive(&blob, 1503).unwrap();
        let peer_key = events[0].peer_key;
        let mut gs = GroupSession::create(
            carol_id,
            attacker.account().device().device_id(),
            &attacker.account().device().verifying_key().to_bytes(),
        );
        gs.add_member(victim.member_entry()).unwrap();
        let invite = gs
            .distribution_for_self()
            .encode_signed(attacker.account().device().signing_key())
            .unwrap();
        let c_gid = match victim.handle_group_control_for_session(&peer_key, &invite) {
            kamelio_client::GroupEvent::Invited { group_id, .. } => group_id,
            other => panic!("carol invite failed: {other:?}"),
        };
        assert!(victim.accept_group_invite_quarantined(&c_gid).unwrap());
        Ok((a_gids, vec![c_gid], active_a))
    })
    .unwrap();
    with_app_data(&b.state, |d| {
        for (i, gid) in a_gids.iter().enumerate() {
            d.pending_group_invites.push(PendingGroupInvite {
                group_hex: hex_encode(gid),
                inviter_hex: hex_encode(&alice_id),
                verified: true,
                at: 100 + i as u64,
            });
        }
        d.pending_group_invites.push(PendingGroupInvite {
            group_hex: hex_encode(&c_gids[0]),
            inviter_hex: hex_encode(&carol_id),
            verified: true,
            at: 200,
        });
    })
    .unwrap();

    groups::process_pending_group_invites(&b.state);

    let a_hexes: Vec<String> = a_gids.iter().map(|g| hex_encode(g)).collect();
    let c_hex = hex_encode(&c_gids[0]);
    with_client(&b.state, |c| {
        let ids = c.group_ids();
        assert!(ids.contains(&active_a));
        assert!(!c.group_is_quarantined(&active_a));
        for gid in &a_gids {
            assert!(ids.contains(gid), "失敗分は状態を残して承認待ちに戻せる");
            assert!(c.group_is_quarantined(gid));
            assert!(c.group_is_quarantine_accepted(gid));
        }
        assert!(ids.contains(&c_gids[0]));
        assert!(!c.group_is_quarantined(&c_gids[0]), "成功分は有効化される");
        Ok(())
    })
    .unwrap();
    {
        let d = b.state.app_data.lock().unwrap();
        for ghex in &a_hexes {
            assert!(d.pending_group_invites.iter().any(|p| p.group_hex == *ghex));
            assert!(
                d.pending_seed_groups.iter().all(|p| p.group_hex != *ghex),
                "失敗分にシード配布を予約しない"
            );
        }
        assert!(
            d.pending_group_invites.iter().all(|p| p.group_hex != c_hex),
            "成功分は承認待ちから外れる"
        );
        assert!(
            d.pending_seed_groups.iter().any(|p| p.group_hex == c_hex),
            "成功分はシード配布を予約する"
        );
    }

    // 永続化されている(再読み込みでも成功分は参加済み、失敗分は承認待ちのまま)。
    let vault_path = crate::active_vault_path(&b.state);
    let reloaded = AppState::new(b.dir.clone(), vault_path.clone(), None);
    {
        let _persist = reloaded.persist_lock.lock().unwrap();
        crate::open_and_install_locked(
            &reloaded,
            &vault_path,
            None,
            Zeroizing::new(PASSWORD.into()),
            false,
        )
        .unwrap();
    }
    {
        let d = reloaded.app_data.lock().unwrap();
        for ghex in &a_hexes {
            assert!(d.pending_group_invites.iter().any(|p| p.group_hex == *ghex));
        }
        assert!(d.pending_group_invites.iter().all(|p| p.group_hex != c_hex));
        assert!(d.pending_seed_groups.iter().any(|p| p.group_hex == c_hex));
    }
    with_client(&reloaded, |c| {
        assert!(c.group_ids().contains(&c_gids[0]));
        assert!(!c.group_is_quarantined(&c_gids[0]));
        for gid in &a_gids {
            assert!(c.group_is_quarantined(gid));
        }
        Ok(())
    })
    .unwrap();
}

/// 隔離中に作成者が自分を名簿から外していた場合、検証後に直接承認しても
/// 参加済みにせず、承認待ちとシード配布予約を残さない。
#[test]
fn e2e_quarantined_invite_removed_by_creator_is_not_accepted() {
    let node = start_node();
    let b = device("gqrem", &node);
    let _b_hex = create_account(&b, &node, "Bobi");
    let alice = kamelio_core::account::Account::create(now()).unwrap().account;
    let alice_id = alice.account_id();
    let peer_of = |c: &mut Client| -> kamelio_client::PeerDevice {
        let bundle = c.issue_bundle(1, 1000, 99999).unwrap();
        kamelio_client::PeerDevice {
            account: c.account().account_id(),
            device_id: c.account().device().device_id(),
            ikx_public: c.account().device().ikx_secret().public_key(),
            bundle,
        }
    };
    let make_quarantined_removed = |state: &AppState, tag: &str, at: u64| -> [u8; 32] {
        let gid = with_client(state, |victim| {
            use kamelio_client::group::GroupSession;
            victim.ensure_prekey_stock(20, 20).unwrap();
            let victim_peer = peer_of(victim);
            let mut attacker = Client::new(
                kamelio_core::account::Account::create(now()).unwrap().account,
                5,
                5,
            );
            let blob = attacker
                .send_text(&victim_peer, &format!("hi-{tag}"), at)
                .unwrap();
            let events = victim.receive(&blob, at + 1).unwrap();
            let peer_key = events[0].peer_key;
            let mut gs = GroupSession::create(
                alice_id,
                attacker.account().device().device_id(),
                &attacker.account().device().verifying_key().to_bytes(),
            );
            gs.add_member(victim.member_entry()).unwrap();
            let invite = gs
                .distribution_for_self()
                .encode_signed(attacker.account().device().signing_key())
                .unwrap();
            let gid = match victim.handle_group_control_for_session(&peer_key, &invite) {
                kamelio_client::GroupEvent::Invited { group_id, .. } => group_id,
                other => panic!("invite failed: {other:?}"),
            };
            assert!(victim.accept_group_invite_quarantined(&gid).unwrap());
            // 検証前に作成者が自分を外す。名簿更新は隔離中のため保留される。
            gs.remove_member(
                &victim.account().account_id(),
                &victim.account().device().device_id(),
            )
            .unwrap();
            let removal = gs
                .roster_update_distribution()
                .encode_signed(attacker.account().device().signing_key())
                .unwrap();
            let ev = victim.handle_group_control_for_session(&peer_key, &removal);
            assert!(matches!(ev, kamelio_client::GroupEvent::Error { .. }));
            assert!(victim.group_is_quarantined(&gid));
            Ok(gid)
        })
        .unwrap();
        with_app_data(state, |d| {
            d.pending_group_invites.push(PendingGroupInvite {
                group_hex: hex_encode(&gid),
                inviter_hex: hex_encode(&alice_id),
                verified: true,
                at,
            });
        })
        .unwrap();
        gid
    };

    // 直接承認: 検証後の再生で自分が外れていたため "removed" を返し、
    // 参加済み・シード配布予約にしない。
    let gid_direct = make_quarantined_removed(&b.state, "direct", 1500);
    let direct_hex = hex_encode(&gid_direct);
    assert_eq!(
        groups::accept_group_invite_core(&b.state, &direct_hex).unwrap(),
        groups::INVITE_OUTCOME_REMOVED
    );
    with_client(&b.state, |c| {
        assert!(!c.group_ids().contains(&gid_direct));
        assert!(!c.group_is_quarantined(&gid_direct));
        assert!(c.group_members(&gid_direct).is_empty());
        Ok(())
    })
    .unwrap();
    {
        let d = b.state.app_data.lock().unwrap();
        assert!(
            d.pending_group_invites.iter().all(|p| p.group_hex != direct_hex),
            "承認待ちから外れる"
        );
        assert!(
            d.pending_seed_groups.iter().all(|p| p.group_hex != direct_hex),
            "シード配布を予約しない"
        );
    }

    // 検証完了後の一括有効化: 同じく承認待ちとシード予約を片付け、参加にしない。
    let gid_auto = make_quarantined_removed(&b.state, "auto", 1600);
    let auto_hex = hex_encode(&gid_auto);
    groups::process_pending_group_invites(&b.state);
    with_client(&b.state, |c| {
        assert!(!c.group_ids().contains(&gid_auto));
        assert!(!c.group_is_quarantined(&gid_auto));
        Ok(())
    })
    .unwrap();
    {
        let d = b.state.app_data.lock().unwrap();
        assert!(d.pending_group_invites.iter().all(|p| p.group_hex != auto_hex));
        assert!(d.pending_seed_groups.iter().all(|p| p.group_hex != auto_hex));
    }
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
    let _guard = read_receipt_test_guard();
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
        SendPolicy::Normal,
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
            profile_version: 0,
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

/// フォロー外 DM で、読んだ側が本文を返す前に送った最初の既読水位が、
/// 送信者検証の順序をまたいで開始側に記録される。
#[test]
fn e2e_stranger_dm_first_read_watermark_reaches_initiator() {
    let _guard = read_receipt_test_guard();
    let node = start_node();
    let a = device("sra", &node);
    let b = device("srb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    // どちらも相手を連絡先に入れないフォロー外 DM。A 側は B の本文をまだ受けていないので、
    // 既読水位だけでは送信者を確かめられない従来経路の回帰を試す。
    send_dm_core(&a.state, b_hex.clone(), "はじめまして".into(), None).unwrap();
    poll_messages_core(&b.state).unwrap();
    let at = messages(&b)
        .iter()
        .find(|m| m.peer_hex == a_hex && m.body == "はじめまして")
        .expect("B に A の DM が届く")
        .at;
    assert!(b
        .state
        .app_data
        .lock()
        .unwrap()
        .sender_map
        .iter()
        .any(|x| x.account_hex == a_hex));

    // B は本文を一度も返さずに会話を開いて既読水位だけを送る。
    assert!(messages(&b)
        .iter()
        .all(|m| !(m.peer_hex == a_hex && m.from_me)));
    mark_dm_read_core(&b.state, &a_hex).unwrap();
    let r = poll_messages_core(&a.state).unwrap();
    assert_eq!(
        (r.received, r.read_receipts_advanced),
        (0, true),
        "水位は履歴を増やさず、検証後に既読状態を進める"
    );
    assert_eq!(dm_read_wm(&a, &b_hex), Some(at));
    assert!(a
        .state
        .app_data
        .lock()
        .unwrap()
        .sender_map
        .iter()
        .any(|x| x.account_hex == b_hex));
    assert!(a
        .state
        .app_data
        .lock()
        .unwrap()
        .unverified_dm_reads
        .is_empty());
}

/// 開始側では、帰属済みセッションから届いた sacct なしの水位も端末リスト検証を待たずに記録する。
#[test]
fn e2e_initiator_records_sacctless_session_read_watermark() {
    let _guard = read_receipt_test_guard();
    let node = start_node();
    let a = device("swa", &node);
    let b = device("swb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");

    // A が開始したフォロー外 DM。A は B を連絡先にも sender_map にも持たないが、
    // セッションには開始時に選んだ相手として B が帰属している。
    send_dm_core(
        &a.state,
        b_hex.clone(),
        "sacct なしでも読んでね".into(),
        None,
    )
    .unwrap();
    poll_messages_core(&b.state).unwrap();
    let at = messages(&b)
        .iter()
        .find(|m| m.peer_hex == a_hex && m.body == "sacct なしでも読んでね")
        .expect("B に A の DM が届く")
        .at;
    {
        let d = a.state.app_data.lock().unwrap();
        assert!(!d.contacts.iter().any(|c| c.account_hex == b_hex));
        assert!(!d.sender_map.iter().any(|x| x.account_hex == b_hex));
    }

    // sacct を付けない旧形式の水位だけを返す。開始側のセッション帰属だけで記録できる。
    social::send_app_meta(
        &b.state,
        gen_of(&b.state),
        &hex_to_account(&a_hex).unwrap(),
        social::AppMeta {
            wm: Some(at),
            ..Default::default()
        },
        SendPolicy::Normal,
    )
    .unwrap();
    let r = poll_messages_core(&a.state).unwrap();
    assert_eq!((r.received, r.read_receipts_advanced), (0, true));
    assert_eq!(dm_read_wm(&a, &b_hex), Some(at));
    assert!(a
        .state
        .app_data
        .lock()
        .unwrap()
        .unverified_dm_reads
        .is_empty());
}

/// 間引き中に進んだ DM の既読水位は、新着がなくても trailing edge で送られる。
#[test]
fn e2e_dm_read_watermark_trailing_edge() {
    let _guard = read_receipt_test_guard();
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

/// trailing edge は 1 poll あたり DM 4 件までに制限し、
/// 最近記録された会話を優先して残りを次の poll に回す。
#[test]
fn e2e_dm_read_watermark_flush_is_limited_per_poll() {
    let _guard = read_receipt_test_guard();
    let node = start_node();
    let a = device("fla", &node);
    let b = device("flb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");

    let keys: Vec<String> = (0..6)
        .map(|i| format!("d:{a_hex}:flush-{i}-{b_hex}"))
        .collect();
    for (i, key) in keys.iter().enumerate() {
        record_pending_read(false, key, &a_hex, &b_hex, 1_000 + i as u64, None);
    }
    let remaining_keys = || {
        pending_reads_snapshot(false)
            .into_iter()
            .filter(|p| keys.contains(&p.key))
            .map(|p| p.key)
            .collect::<Vec<_>>()
    };

    poll_messages_core(&a.state).unwrap();
    assert_eq!(
        remaining_keys(),
        vec![keys[0].clone(), keys[1].clone()],
        "1 回目は新しい 4 件だけを送り、古い 2 件を残す"
    );

    poll_messages_core(&a.state).unwrap();
    assert!(
        remaining_keys().is_empty(),
        "2 回目の poll で残りが送られる"
    );
}

/// 間引き中に進んだグループの既読水位も、新着なしの poll で trailing edge 送信される。
#[test]
fn e2e_group_read_watermark_trailing_edge() {
    let _guard = read_receipt_test_guard();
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

/// 既読送信をオフにした viewer の pending だけを捨て、別 viewer の pending は残す。
#[test]
fn pending_read_discard_is_scoped_to_viewer() {
    let _guard = read_receipt_test_guard();
    let viewer_a = "aa".repeat(32);
    let viewer_b = "bb".repeat(32);
    let target = "cc".repeat(32);
    for group in [false, true] {
        let prefix = if group { "g" } else { "d" };
        record_pending_read(
            group,
            &format!("{prefix}:{viewer_a}:discard-test-{target}"),
            &viewer_a,
            &target,
            1_000,
            None,
        );
        record_pending_read(
            group,
            &format!("{prefix}:{viewer_b}:discard-test-{target}"),
            &viewer_b,
            &target,
            1_000,
            None,
        );
    }

    clear_pending_reads_for_viewer(&viewer_a);

    for group in [false, true] {
        let pending = pending_reads_snapshot(group);
        assert!(
            pending.iter().all(|p| p.self_hex != viewer_a),
            "設定をオフにした viewer の pending は DM/グループとも消える"
        );
        assert!(
            pending.iter().any(|p| p.self_hex == viewer_b),
            "別 viewer の pending は残る"
        );
    }
    clear_pending_reads_for_viewer(&viewer_b);
}

/// flush が最初に取った snapshot を回し続けず、送信中の off で残りを止める。
/// 2 件目の直前で off にするので、loop 側の再確認が無ければ hook が 3 回目に進み、
/// 暗号化直前の再確認が無ければ 2 件目まで送られてしまう。
#[test]
fn read_receipts_off_during_flush_stops_remaining_snapshot_entries() {
    let _guard = read_receipt_test_guard();
    let node = start_node();
    let a = device("flstopa", &node);
    let b = device("flstopb", &node);
    let a_hex = create_account(&a, &node, "FlushStopA");
    let b_hex = create_account(&b, &node, "FlushStopB");
    add_contact_core(&a.state, &b_hex).unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();

    let keys: Vec<String> = (0..3)
        .map(|i| format!("d:{a_hex}:flush-stop-{i}-{b_hex}"))
        .collect();
    for (i, key) in keys.iter().enumerate() {
        record_pending_read(false, key, &a_hex, &b_hex, 2_000 + i as u64, None);
    }

    let mut hook_calls = 0usize;
    {
        let mut disable_on_second = || {
            hook_calls += 1;
            if hook_calls == 2 {
                // hook は persist_lock を保持した暗号化直前で走る。setter を呼ぶと
                // 同じロックを取り直してデッドロックするので、設定値だけを直接倒す。
                with_app_data(&a.state, |d| d.read_receipts = false).unwrap();
            }
        };
        flush_pending_read_receipts_impl(&a.state, &mut disable_on_second);
    }

    assert_eq!(
        hook_calls, 2,
        "off 後は snapshot に残っている次の会話へ進まない"
    );
    let sent = keys.iter().filter(|key| last_read_sent_wm(key) > 0).count();
    assert_eq!(sent, 1, "off と競合した 2 件目は暗号化せず送らない");
}

/// ロックではその viewer の pending 既読水位を捨て、解除しても旧水位を送らない。
/// アカウント切り替えでも同じ clear_session_caches を通ることを、別アカウントの作成で確かめる。
#[test]
fn lock_and_account_switch_discard_pending_read_watermark() {
    let _guard = read_receipt_test_guard();
    let node = start_node();
    let a = device("lockrra", &node);
    let b = device("lockrrb", &node);
    let a_hex = create_account(&a, &node, "LockReceiptA");
    let b_hex = create_account(&b, &node, "LockReceiptB");
    add_contact_core(&a.state, &b_hex).unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();

    let key = format!("d:{a_hex}:lock-{b_hex}");
    record_pending_read(false, &key, &a_hex, &b_hex, 1_000, None);
    assert!(pending_reads_snapshot(false).iter().any(|p| p.key == key));

    crate::lock_app_core(&a.state);
    assert!(
        pending_reads_snapshot(false).iter().all(|p| p.key != key),
        "ロックで pending は破棄される"
    );

    let path = crate::active_vault_path(&a.state);
    {
        let _persist = a.state.persist_lock.lock().unwrap();
        crate::open_and_install_locked(
            &a.state,
            &path,
            None,
            Zeroizing::new(PASSWORD.to_string()),
            false,
        )
        .unwrap();
    }
    poll_messages_core(&a.state).unwrap();
    poll_messages_core(&b.state).unwrap();
    assert_eq!(
        dm_read_wm(&b, &a_hex),
        None,
        "ロック前の pending 水位は解除後の flush で送られない"
    );

    record_pending_read(false, &key, &a_hex, &b_hex, 1_000, None);
    assert!(pending_reads_snapshot(false).iter().any(|p| p.key == key));
    let _second = create_account(&a, &node, "SecondAccount");
    assert!(
        pending_reads_snapshot(false).iter().all(|p| p.key != key),
        "アカウント切り替えでも pending は破棄される"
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

/// OS 通知イベントはアカウント付きで、開始時の世代・アカウントから変わっていたら
/// 取り出さない(別セッションの通知を混ぜない)。
#[test]
fn os_notifications_event_is_scoped_to_session_account() {
    let node = start_node();
    let a = device("osgen", &node);
    let a_hex = create_account(&a, &node, "Alice");
    a.state
        .unlocked_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
    let gen = gen_of(&a.state);
    let notif = |id: &str| Notif {
        id: id.into(),
        kind: "follow".into(),
        actor_hex: "aa".repeat(32),
        post_key: String::new(),
        text: "本文".into(),
        at: now(),
        event_at: 0,
    };
    let queue = |state: &AppState, id: &str| {
        state.os_notifs.lock().unwrap().push(notif(id));
    };

    queue(&a.state, "n1");
    let event = take_os_notifications_event(&a.state, gen, &a_hex).expect("同一セッション");
    assert_eq!(event.account, a_hex);
    assert_eq!(event.items.len(), 1);
    assert_eq!(event.items[0].id, "n1");
    // フロントが期待する JSON のフィールド名は account / items。
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["account"], serde_json::json!(a_hex));
    assert!(json["items"].is_array());
    assert!(take_os_notifications_event(&a.state, gen, &a_hex).is_none());

    queue(&a.state, "n2");
    assert!(
        take_os_notifications_event(&a.state, gen + 1, &a_hex).is_none(),
        "世代が変わったら古い通知を取り出さない"
    );
    assert!(
        a.state.os_notifs.lock().unwrap().is_empty(),
        "取り出しを断った待ち行列は捨てる"
    );
    queue(&a.state, "n2b");
    assert!(
        take_os_notifications_event(&a.state, gen, &"ff".repeat(32)).is_none(),
        "アカウントが一致しなければ取り出さない"
    );
    assert!(a.state.os_notifs.lock().unwrap().is_empty());
    queue(&a.state, "n2c");
    let event = take_os_notifications_event(&a.state, gen, &a_hex).expect("同じアカウントで取り出す");
    assert_eq!(event.items[0].id, "n2c");

    queue(&a.state, "n3");
    crate::bump_session(&a.state);
    assert!(
        take_os_notifications_event(&a.state, gen, &a_hex).is_none(),
        "セッション世代が進んだら取り出さない"
    );
    assert!(a.state.os_notifs.lock().unwrap().is_empty());
}

/// 古いセッションの poll が後から終わっても、新しいセッションが積んだ OS 通知を
/// 捨てない(待ち行列全体を drain しない)。古い世代・アカウントの分だけを破棄する。
#[test]
fn stale_poll_keeps_new_session_os_notifications() {
    let node = start_node();
    let a = device("osstale", &node);
    let a_hex = create_account(&a, &node, "Alice");
    a.state
        .unlocked_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
    let old_gen = gen_of(&a.state);
    let now_ts = now();
    let notif = |id: &str, text: &str| Notif {
        id: id.into(),
        kind: "follow".into(),
        actor_hex: "aa".repeat(32),
        post_key: String::new(),
        text: text.into(),
        at: now_ts,
        event_at: 0,
    };
    with_app_data(&a.state, |d| d.notifications.push(notif("old", "旧"))).unwrap();
    crate::engine::collect_os_notifications(&a.state, 0);

    // 別アカウントへ切り替わり、新しいセッションの通知が待ち行列へ入る。
    let b_hex = create_account(&a, &node, "Bob");
    a.state
        .unlocked_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
    with_app_data(&a.state, |d| d.notifications.push(notif("new", "新"))).unwrap();
    crate::engine::collect_os_notifications(&a.state, 0);

    // 切り替え前の poll が終わったときの stale 呼び出し。
    assert!(
        take_os_notifications_event(&a.state, old_gen, &a_hex).is_none(),
        "古いセッションの poll はイベントを出さない"
    );
    let new_gen = gen_of(&a.state);
    let event = take_os_notifications_event(&a.state, new_gen, &b_hex)
        .expect("新しいセッションの通知は残る");
    assert_eq!(event.account, b_hex);
    assert_eq!(event.items.len(), 1);
    assert_eq!(event.items[0].id, "new");

    // 同じアカウントでも世代が進んだ後に待ち行列へ新旧が並んだ場合、古い世代の
    // poll は自分の分だけを破棄し、新しい世代の通知を残す。
    let gen_old = gen_of(&a.state);
    with_app_data(&a.state, |d| d.notifications.push(notif("gen-old", "旧世代"))).unwrap();
    crate::engine::collect_os_notifications(&a.state, 0);
    crate::bump_session(&a.state);
    with_app_data(&a.state, |d| d.notifications.push(notif("gen-new", "新世代"))).unwrap();
    crate::engine::collect_os_notifications(&a.state, 0);
    assert!(
        take_os_notifications_event(&a.state, gen_old, &b_hex).is_none(),
        "古い世代の poll は古い通知だけを破棄する"
    );
    let current_gen = gen_of(&a.state);
    let event = take_os_notifications_event(&a.state, current_gen, &b_hex)
        .expect("新しい世代の通知は残る");
    assert_eq!(event.items.len(), 1);
    assert_eq!(event.items[0].id, "gen-new");
}

/// タイマー変更の通知(dm_disappear)は OS 通知に出さない — 反復の変更で
/// OS 通知を連打される嫌がらせの経路を断つ(アプリ内の一覧には出る)。
#[test]
fn dm_disappear_notif_never_reaches_os_notifications() {
    let node = start_node();
    let a = device("nosd", &node);
    let _a_hex = create_account(&a, &node, "Alice");
    let peer = "bb".repeat(32);
    let now_ts = now();
    with_app_data(&a.state, |d| {
        d.notifications.push(Notif {
            id: format!("dmsec:{peer}"),
            kind: "dm_disappear".into(),
            actor_hex: peer.clone(),
            post_key: String::new(),
            text: "86400".into(),
            at: now_ts,
            event_at: 0,
        });
    })
    .unwrap();
    crate::engine::collect_os_notifications(&a.state, 0);
    assert!(
        crate::engine::drain_os_notifications(&a.state).is_empty(),
        "dm_disappear は OS 通知に出さない"
    );
    // アプリ内の通知一覧には残る(利用者は変更に気付ける)。
    assert!(a
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .any(|n| n.kind == "dm_disappear"));
}

/// 初回同期や復元でまとめて届く過去の反応は OS 通知に出さず(event_at が古いもの)、
/// 新しいものでも閾値以上まとまるときは集約の 1 件にする。
#[test]
fn e2e_os_notifications_suppress_stale_and_coalesce_bursts() {
    let node = start_node();
    let a = device("osage", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _ = a_hex;
    let now_ts = now();
    let notif = |id: &str, kind: &str, event_at: u64| Notif {
        id: id.into(),
        kind: kind.into(),
        actor_hex: "aa".repeat(32),
        post_key: String::new(),
        text: "本文".into(),
        at: now_ts,
        event_at,
    };
    let queue = |state: &AppState, items: Vec<Notif>| {
        state.os_notifs.lock().unwrap().extend(items);
    };

    // 古い出来事(event_at が 24h より前)は drain しても出ない。時刻不明(0)は従来どおり出る。
    queue(
        &a.state,
        vec![
            notif("old1", "like", now_ts - 48 * 3600),
            notif("old2", "reply", now_ts - 25 * 3600),
        ],
    );
    assert!(
        drain_os_notifications(&a.state).is_empty(),
        "古い出来事は OS 通知に出さない"
    );
    queue(&a.state, vec![notif("unknown-age", "follow", 0)]);
    assert_eq!(
        drain_os_notifications(&a.state).len(),
        1,
        "時刻不明は従来どおり出す"
    );

    // 新しいものが閾値(4)未満なら個別に出る。
    queue(
        &a.state,
        vec![
            notif("f1", "like", now_ts - 60),
            notif("f2", "like", now_ts - 30),
        ],
    );
    assert_eq!(drain_os_notifications(&a.state).len(), 2);

    // 閾値以上まとまると集約の 1 件になり、種類ごとの件数が本文に入る。
    queue(
        &a.state,
        vec![
            notif("b1", "like", now_ts),
            notif("b2", "like", now_ts),
            notif("b3", "like", now_ts),
            notif("b4", "reply", now_ts),
        ],
    );
    let digested = drain_os_notifications(&a.state);
    assert_eq!(digested.len(), 1, "まとまった分は集約の 1 件");
    assert_eq!(digested[0].id, "digest");
    assert!(
        digested[0].body.contains("いいね 3 件") && digested[0].body.contains("返信 1 件"),
        "kind ごとの件数を載せる: {}",
        digested[0].body
    );

    // アンロック直後の猶予中は OS 通知を出さない(取り出したキューも残さない)。
    a.state
        .unlocked_at
        .store(now_ts, std::sync::atomic::Ordering::Relaxed);
    queue(&a.state, vec![notif("quiet", "follow", now_ts)]);
    assert!(drain_os_notifications(&a.state).is_empty());
    a.state.unlocked_at.store(
        now_ts.saturating_sub(crate::engine::OS_NOTIF_STARTUP_QUIET_SECS + 1),
        std::sync::atomic::Ordering::Relaxed,
    );
    assert!(
        drain_os_notifications(&a.state).is_empty(),
        "猶予中に捨てた通知は後から出ない"
    );
    queue(&a.state, vec![notif("after-quiet", "follow", now_ts)]);
    assert_eq!(drain_os_notifications(&a.state).len(), 1);
    a.state
        .unlocked_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
}


/// 既読送信を切る setter は、次の poll を待たずその viewer の pending を即時に捨てる。
#[test]
fn read_receipts_off_discards_pending_immediately_via_setter() {
    let _guard = read_receipt_test_guard();
    let node = start_node();
    let a = device("rrsetter", &node);
    let viewer = create_account(&a, &node, "ReceiptSetter");
    let target = format!("rr-setter-{}", std::process::id());
    let key = format!("d:{viewer}:{target}");
    record_pending_read(false, &key, &viewer, &target, 1_000, None);
    assert!(pending_reads_snapshot(false).iter().any(|p| p.key == key));

    social::set_read_receipts_core(&a.state, false).unwrap();
    assert!(
        pending_reads_snapshot(false).iter().all(|p| p.key != key),
        "off にした時点で pending は残らない"
    );

    social::set_read_receipts_core(&a.state, true).unwrap();
    assert!(
        pending_reads_snapshot(false).iter().all(|p| p.key != key),
        "off→on が poll 間隔内でも破棄済みの pending は復活しない"
    );
}

/// opened の記録は、永続化前の世代再確認に落ちたら現在のアカウントへ書かない。
#[test]
fn note_opened_write_is_dropped_after_generation_changes() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "kamelio-opened-generation-test-{}-{nanos}",
        std::process::id()
    ));
    let state = AppState::new(dir.clone(), dir.join("kamelio-vault.bin"), None);
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    state
        .session_gen
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        note_dm_opened_locked(&state, gen, &"aa".repeat(32), now()).unwrap_err(),
        social::ACCOUNT_SWITCHED
    );
    assert!(state.app_data.lock().unwrap().dm_opened.is_empty());
}

/// DM 送信の暗号化直前で世代が変わったら、履歴にも残さず送信しない。
#[test]
fn dm_send_generation_boundary_prevents_cross_account_send() {
    let node = start_node();
    let a = device("gendma", &node);
    let b = device("gendmb", &node);
    let a_hex = create_account(&a, &node, "GenDmA");
    let b_hex = create_account(&b, &node, "GenDmB");
    add_contact_core(&a.state, &b_hex).unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();

    let state_ref = &a.state;
    let err = send_dm_core_impl(
        &a.state,
        b_hex.clone(),
        "世代境界の本文".into(),
        None,
        || {
            state_ref
                .session_gen
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        },
        || {},
    )
    .unwrap_err();
    assert_eq!(err, social::ACCOUNT_SWITCHED);
    assert!(
        messages(&a).iter().all(|m| m.body != "世代境界の本文"),
        "世代不一致で暗号化していない本文を履歴に残さない"
    );
    poll_messages_core(&b.state).unwrap();
    assert!(
        messages(&b).iter().all(|m| m.body != "世代境界の本文"),
        "切り替え後の別主体から本文が出ない"
    );
}

/// グループ招待は、発見後の critical section で世代が変わっていたら名簿を進めない。
#[test]
fn group_invite_generation_boundary_leaves_roster_unchanged() {
    let node = start_node();
    let a = device("geninva", &node);
    let b = device("geninvb", &node);
    let _a_hex = create_account(&a, &node, "GenInvA");
    let b_hex = create_account(&b, &node, "GenInvB");
    let gid = with_client(&a.state, |c| Ok(c.create_group())).unwrap();
    let ghex = hex_encode(&gid);
    let before = with_client(&a.state, |c| Ok(c.group_members(&gid).len())).unwrap();

    let state_ref = &a.state;
    let err = invite_to_group_core_impl(&a.state, ghex, b_hex, || {
        state_ref
            .session_gen
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    })
    .unwrap_err();
    assert_eq!(err, social::ACCOUNT_SWITCHED);
    let after = with_client(&a.state, |c| Ok(c.group_members(&gid).len())).unwrap();
    assert_eq!(after, before, "世代不一致では招待の名簿変更を確定しない");
}

/// メンバー除去も、暗号化/永続化の critical section 前の世代不一致では名簿を変えない。
#[test]
fn group_remove_generation_boundary_leaves_roster_unchanged() {
    let node = start_node();
    let a = device("genrma", &node);
    let b = device("genrmb", &node);
    let _a_hex = create_account(&a, &node, "GenRmA");
    let b_hex = create_account(&b, &node, "GenRmB");
    let (gid, ghex) = accepted_group(&a, &b, &b_hex);
    let before = with_client(&a.state, |c| Ok(c.group_members(&gid).len())).unwrap();
    assert!(before >= 2, "accepted_group に自分と B がいる");
    let pending_before = a
        .state
        .app_data
        .lock()
        .unwrap()
        .pending_seed_groups
        .iter()
        .filter(|p| p.group_hex == ghex)
        .count();

    let state_ref = &a.state;
    let err = groups::remove_member_core_impl(
        &a.state,
        &gid,
        &hex_to_account(&b_hex).unwrap(),
        || {
            state_ref
                .session_gen
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        },
    )
    .unwrap_err();
    assert_eq!(err, social::ACCOUNT_SWITCHED);
    let after = with_client(&a.state, |c| Ok(c.group_members(&gid).len())).unwrap();
    assert_eq!(after, before, "世代不一致では除去を確定しない");
    let pending_after = a
        .state
        .app_data
        .lock()
        .unwrap()
        .pending_seed_groups
        .iter()
        .filter(|p| p.group_hex == ghex)
        .count();
    assert_eq!(
        pending_after, pending_before,
        "暗号化していないのに再配布 pending の状態を変えない"
    );
}

/// pending シード配布は世代不一致なら暗号化せず、旧アカウントの pending を残す。
#[test]
fn pending_seed_distribution_stops_at_generation_boundary() {
    let node = start_node();
    let a = device("genseeda", &node);
    let b = device("genseedb", &node);
    let _a_hex = create_account(&a, &node, "GenSeedA");
    let b_hex = create_account(&b, &node, "GenSeedB");
    let (_gid, ghex) = accepted_group(&a, &b, &b_hex);
    with_app_data(&a.state, |d| groups::mark_seed_pending(d, &ghex, now())).unwrap();

    let state_ref = &a.state;
    let mut bumped = false;
    process_pending_seed_distributions_impl(&a.state, || {
        if !bumped {
            bumped = true;
            state_ref
                .session_gen
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .pending_seed_groups
            .iter()
            .any(|p| p.group_hex == ghex),
        "世代不一致なら pending を完了扱いにしない"
    );
    let received = poll_messages_core(&b.state).unwrap().received;
    assert_eq!(received, 0, "世代不一致後に新しい配布を送らない");
}

/// 解除済み端末は、グループ本文だけでなく招待・除去・退出の制御送信も拒否する。
#[test]
fn revoked_device_cannot_send_group_messages_or_control() {
    let node = start_node();
    let a = device("revga", &node);
    let b = device("revgb", &node);
    let c = device("revgc", &node);
    let _a_hex = create_account(&a, &node, "RevokedA");
    let b_hex = create_account(&b, &node, "RevokedB");
    let c_hex = create_account(&c, &node, "RevokedC");
    let (gid, ghex) = accepted_group(&a, &b, &b_hex);
    with_app_data(&a.state, |d| d.device_revoked = true).unwrap();

    assert_eq!(
        send_group_message_core(&a.state, ghex.clone(), "送れない".into()).unwrap_err(),
        "device revoked"
    );
    assert_eq!(
        invite_to_group_core(&a.state, ghex.clone(), c_hex).unwrap_err(),
        "device revoked"
    );
    assert_eq!(
        groups::remove_member_core(&a.state, &gid, &hex_to_account(&b_hex).unwrap()).unwrap_err(),
        "device revoked"
    );
    assert_eq!(
        groups::leave_group_core(&a.state, &ghex).unwrap_err(),
        "device revoked"
    );
    let members = with_client(&a.state, |cc| Ok(cc.group_members(&gid).len())).unwrap();
    assert!(members >= 2, "拒否された制御操作で名簿が変わらない");
}

/// 既読メタは、最初の確認のあとでノードが消えた race を成功と混同しない。
#[test]
fn read_receipt_meta_reports_not_sendable_when_nodes_disappear_in_race() {
    let node = start_node();
    let a = device("metaracea", &node);
    let b = device("metaraceb", &node);
    let _a_hex = create_account(&a, &node, "MetaRaceA");
    let b_hex = create_account(&b, &node, "MetaRaceB");
    let target = hex_to_account(&b_hex).unwrap();
    let outcome = social::send_app_meta_impl(
        &a.state,
        gen_of(&a.state),
        &target,
        social::AppMeta {
            wm: Some(42),
            ..Default::default()
        },
        None,
        SendPolicy::ReadReceipt,
        || {
            with_app_data(&a.state, |d| d.nodes.clear()).unwrap();
        },
    )
    .unwrap();
    assert_eq!(outcome, social::MetaSendOutcome::NotSendable);
}

/// 端末リンクの confirm は端末登録の永続化をコミット点にし、deposit 失敗を再送できる。
#[test]
fn link_confirm_persists_device_and_pending_transfer_before_deposit() {
    let node = start_node();
    let a = device("linkorda", &node);
    let j = device("linkordj", &node);
    let a_hex = create_account(&a, &node, "LinkOrderA");

    let code = devices::link_join_start_core(&j.state).unwrap();
    devices::link_accept_start_core(&a.state, code).unwrap();
    let mut verified = false;
    for _ in 0..20 {
        let js = devices::link_join_poll_core(&j.state).unwrap();
        let as_ = devices::link_accept_poll_core(&a.state).unwrap();
        if js.phase == "verify" && as_.phase == "verify" {
            verified = true;
            break;
        }
    }
    assert!(verified, "リンクがコード照合まで進む");

    let forced = |_state: &AppState, _node: &str, _master: &[u8; 32], _blob: &[u8], _route: NetRoute| {
        Err("forced deposit failure".to_string())
    };
    let err = devices::link_accept_confirm_core_with(&a.state, forced).unwrap_err();
    assert_eq!(err, devices::LINK_TRANSFER_DEPOSIT_FAILED);
    let (device_hex, blob_len) = {
        let d = a.state.app_data.lock().unwrap();
        let p = d
            .pending_link_transfers
            .first()
            .expect("deposit 失敗でも転送 pending が残る");
        assert!(
            d.own_devices.iter().any(|o| o.device_hex == p.device_hex),
            "deposit 前に端末登録が永続化側で確定している"
        );
        (p.device_hex.clone(), p.blob.len())
    };
    assert!(blob_len > 0);

    // 再送処理は同じ blob/master を使い、成功したら pending を片付ける。
    with_app_data(&a.state, |d| {
        if let Some(p) = d
            .pending_link_transfers
            .iter_mut()
            .find(|p| p.device_hex == device_hex)
        {
            p.last_attempt = 0;
        }
    })
    .unwrap();
    devices::process_pending_link_transfers(&a.state);
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .pending_link_transfers
            .iter()
            .all(|p| p.device_hex != device_hex),
        "再送成功で pending は消える"
    );

    let mut ready = false;
    for _ in 0..20 {
        if devices::link_join_poll_core(&j.state).unwrap().phase == "ready" {
            ready = true;
            break;
        }
    }
    assert!(ready, "再送された転送を新しい端末が受け取れる");
    devices::link_join_finish_core(&j.state, PASSWORD.into()).unwrap();
    assert_eq!(account_hex(&j), a_hex);
}


/// 世代不一致で送られなかった DM は、送信済みと区別できるよう未送信のまま残る。
#[test]
fn dm_generation_boundary_leaves_message_marked_unsent() {
    let node = start_node();
    let a = device("unsenta", &node);
    let b = device("unsentb", &node);
    let a_hex = create_account(&a, &node, "UnsentA");
    let b_hex = create_account(&b, &node, "UnsentB");
    add_contact_core(&a.state, &b_hex).unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();

    let state_ref = &a.state;
    let err = send_dm_core_impl(
        &a.state,
        b_hex.clone(),
        "世代境界で送らない本文".into(),
        None,
        || {},
        || {
            state_ref
                .session_gen
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        },
    )
    .unwrap_err();
    assert_eq!(err, social::ACCOUNT_SWITCHED);
    let m = messages(&a)
        .into_iter()
        .find(|m| m.body == "世代境界で送らない本文")
        .expect("永続化済みの本文は履歴に残る");
    assert!(m.from_me);
    assert!(m.unsent, "network commit 前に止めた DM は未送信と分かる");
    poll_messages_core(&b.state).unwrap();
    assert!(
        messages(&b).iter().all(|m| m.body != "世代境界で送らない本文"),
        "世代不一致後に配送しない"
    );
}

/// 反応のローカル状態は投稿確定の critical section に入る。世代不一致では汚染しない。
#[test]
fn reaction_generation_boundary_does_not_mutate_local_state() {
    let node = start_node();
    let a = device("reactgen", &node);
    let _a_hex = create_account(&a, &node, "ReactGen");
    let key = format!("{}.{}.1.{}", "11".repeat(32), "22".repeat(16), "33".repeat(32));
    let state_ref = &a.state;
    let err = social::react_post_with_impl(&a.state, key.clone(), "like".into(), None, || {
        state_ref
            .session_gen
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    })
    .unwrap_err();
    assert_eq!(err, social::ACCOUNT_SWITCHED);
    assert!(
        !social::reaction_on(&a.state.app_data.lock().unwrap(), &key, true),
        "世代不一致でいいね状態を変更しない"
    );
}

/// 名簿が満杯の招待は、追加済み端末や進んだエポックを残さず失敗する。
#[test]
fn group_invite_at_capacity_leaves_roster_and_epoch_unchanged() {
    let node = start_node();
    let a = device("capa", &node);
    let b = device("capb", &node);
    let _a_hex = create_account(&a, &node, "CapA");
    let b_hex = create_account(&b, &node, "CapB");
    let gid = with_client(&a.state, |c| Ok(c.create_group())).unwrap();
    let ghex = hex_encode(&gid);
    with_client(&a.state, |c| {
        let base = c
            .group_members(&gid)
            .into_iter()
            .next()
            .ok_or("missing creator".to_string())?;
        while c.group_members(&gid).len() < kamelio_client::MAX_GROUP_MEMBERS {
            c.group_add_member(&gid, synthetic_member(base.account))
                .map_err(|_| "fill failed".to_string())?;
        }
        Ok(())
    })
    .unwrap();
    let before = with_client(&a.state, |c| {
        Ok((c.group_members(&gid).len(), c.group_epoch(&gid)))
    })
    .unwrap();
    let err = invite_to_group_core(&a.state, ghex, b_hex).unwrap_err();
    assert!(err.contains("人数上限"), "unexpected error: {err}");
    let after = with_client(&a.state, |c| {
        Ok((c.group_members(&gid).len(), c.group_epoch(&gid)))
    })
    .unwrap();
    assert_eq!(after, before, "容量超過では名簿もエポックも進めない");
    assert_eq!(
        poll_messages_core(&b.state).unwrap().received,
        0,
        "容量超過の招待配布を送らない"
    );
}

/// pending シード配布は、発見中に名簿が変わっていたら暗号化せず次回へ残す。
#[test]
fn pending_seed_distribution_retries_when_roster_changes_during_discovery() {
    let node = start_node();
    let a = device("seedrosta", &node);
    let b = device("seedrostb", &node);
    let _a_hex = create_account(&a, &node, "SeedRostA");
    let b_hex = create_account(&b, &node, "SeedRostB");
    let (gid, ghex) = accepted_group(&a, &b, &b_hex);
    with_app_data(&a.state, |d| groups::mark_seed_pending(d, &ghex, now())).unwrap();

    let mut changed = false;
    process_pending_seed_distributions_impl(&a.state, || {
        if changed {
            return;
        }
        changed = true;
        // persist_lock → client の順で、発見済み名簿に 1 端末足す。
        with_client(&a.state, |c| {
            let b_account = hex_to_account(&b_hex).unwrap();
            c.group_add_member(&gid, synthetic_member(b_account))
                .map_err(|_| "hook add failed".to_string())
        })
        .unwrap();
    });
    let p = a
        .state
        .app_data
        .lock()
        .unwrap()
        .pending_seed_groups
        .iter()
        .find(|p| p.group_hex == ghex)
        .cloned()
        .expect("名簿変更時は pending を残す");
    assert_eq!(p.rounds, 0);
    assert_eq!(p.last_attempt, 0, "暗号化していない試行を進めない");
    assert_eq!(
        poll_messages_core(&b.state).unwrap().received,
        0,
        "名簿が変わった発見結果で配布を送らない"
    );
}

/// リンク直後、新しい端末をまだ含まない古い兄弟端末の公開が先にノードへ届いても、
/// その端末を解除と誤認して落とさない(新しい端末が解除扱いにならない)。
#[test]
fn e2e_stale_sibling_publication_between_link_and_publish_keeps_new_device() {
    let node = start_node();
    let a = device("linkstale-a", &node);
    let c = device("linkstale-c", &node);
    let _a_hex = create_account(&a, &node, "LinkStale");
    // 既存端末 A と C が同じ端末リストに載っている状態を作る。
    link_device_account(&a, &c);

    // B を A にリンクするが、A も B もまだ公開しない。
    let b = device("linkstale-b", &node);
    let code = devices::link_join_start_core(&b.state).unwrap();
    devices::link_accept_start_core(&a.state, code).unwrap();
    let mut verified = false;
    for _ in 0..20 {
        let js = devices::link_join_poll_core(&b.state).unwrap();
        let as_ = devices::link_accept_poll_core(&a.state).unwrap();
        if js.phase == "verify" && as_.phase == "verify" {
            assert_eq!(js.code, as_.code);
            verified = true;
            break;
        }
    }
    assert!(verified);
    devices::link_accept_confirm_core(&a.state).unwrap();
    let mut ready = false;
    for _ in 0..20 {
        if devices::link_join_poll_core(&b.state).unwrap().phase == "ready" {
            ready = true;
            break;
        }
    }
    assert!(ready);
    devices::link_join_finish_core(&b.state, PASSWORD.into()).unwrap();

    // C は B を知らないまま(リンク前に確定した内容の)次版を公開する。時刻は
    // B のリンク後に進んでいるが、B を含まない。
    publish_identity_core(&c.state, None).unwrap();

    // A が公開すると、ノード上の C の新しいリストを読む。B を残して公開すること。
    publish_identity_core(&a.state, None).unwrap();
    assert!(
        !a.state.app_data.lock().unwrap().device_revoked,
        "A must not consider itself revoked"
    );
    let b_hex = with_client(&b.state, |c| {
        Ok(hex_encode(&c.account().device().device_id()))
    })
    .unwrap();
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .own_devices
            .iter()
            .any(|o| o.device_hex == b_hex),
        "A must keep the newly linked device"
    );
    // B の公開も解除扱いにならない。
    publish_identity_core(&b.state, None).unwrap();
    assert!(!b.state.app_data.lock().unwrap().device_revoked);
    // ノード上の端末リストにも B が載っている。
    let acc = hex_to_account(&_a_hex).unwrap();
    let (_, raw) = {
        let mut conn = NodeClient::connect(&node).unwrap();
        conn.get_object(kamelio_net::protocol::objkind::DEVICE_LIST, &acc)
            .unwrap()
            .expect("device list")
    };
    let dl = kamelio_core::objects::SignedObject::<kamelio_core::objects::DeviceList>::decode_envelope(&raw)
        .unwrap();
    let b_id: [u8; 16] = hex_decode(&b_hex).unwrap().try_into().unwrap();
    assert!(
        dl.payload.devices.iter().any(|e| e.device_id == b_id),
        "B must remain listed on the node"
    );
}

/// 受け入れ側のローカル公開版がノード上の検証済みリストより遅れていても、
/// 新端末はリンク時にノードの最新版を基準にするため、リンク前の自分不在リストで
/// 誤って解除扱いにならない。
#[test]
fn e2e_link_baseline_uses_node_list_ahead_of_acceptor() {
    let node = start_node();
    let a = device("linkbase-a", &node);
    let c = device("linkbase-c", &node);
    let a_hex = create_account(&a, &node, "LinkBase");
    link_device_account(&a, &c);
    // C がもう一度公開してノード上の端末リストを進める(その間 A は公開しないので、
    // A のローカル device_list_version はノードの版より遅れたまま)。
    publish_identity_core(&c.state, None).unwrap();
    let a_local = a.state.app_data.lock().unwrap().device_list_version;
    let acc = hex_to_account(&a_hex).unwrap();
    let node_list_version = {
        let (_, raw) = NodeClient::connect(&node)
            .unwrap()
            .get_object(kamelio_net::protocol::objkind::DEVICE_LIST, &acc)
            .unwrap()
            .expect("device list");
        kamelio_core::objects::SignedObject::<kamelio_core::objects::DeviceList>::decode_envelope(
            &raw,
        )
        .unwrap()
        .payload
        .version
    };
    assert!(
        node_list_version > a_local,
        "setup: acceptor local must lag node list (local {a_local}, node {node_list_version})"
    );

    // B を A にリンクする(どちらもまだ公開しない)。
    let b = device("linkbase-b", &node);
    link_device_confirm_only(&a, &b);
    {
        let bd = b.state.app_data.lock().unwrap();
        assert!(
            bd.link_baseline_version >= node_list_version,
            "link baseline {} must account for node list version {}",
            bd.link_baseline_version,
            node_list_version
        );
    }
    // B が先に公開する。ノードのリストはリンク前の版で B を含まないが、解除ではない。
    publish_identity_core(&b.state, None).unwrap();
    assert!(
        !b.state.app_data.lock().unwrap().device_revoked,
        "B must not treat the pre-link node list as a revocation"
    );
    let b_hex = with_client(&b.state, |c| {
        Ok(hex_encode(&c.account().device().device_id()))
    })
    .unwrap();
    let b_id: [u8; 16] = hex_decode(&b_hex).unwrap().try_into().unwrap();
    let (_, raw) = NodeClient::connect(&node)
        .unwrap()
        .get_object(kamelio_net::protocol::objkind::DEVICE_LIST, &acc)
        .unwrap()
        .expect("device list");
    let dl =
        kamelio_core::objects::SignedObject::<kamelio_core::objects::DeviceList>::decode_envelope(
            &raw,
        )
        .unwrap();
    assert!(
        dl.payload.devices.iter().any(|e| e.device_id == b_id),
        "B must be published on the node"
    );
}

/// リンク後、新端末がまだ一度も公開する前に受け入れ側がその端末を解除して
/// 公開した場合、新端末はそのリストを本物の解除として検出する。
#[test]
fn e2e_genuine_revocation_between_link_and_first_publish() {
    let node = start_node();
    let a = device("linkrev-a", &node);
    let _a_hex = create_account(&a, &node, "LinkRev");
    let b = device("linkrev-b", &node);
    link_device_confirm_only(&a, &b);
    let b_hex = with_client(&b.state, |c| {
        Ok(hex_encode(&c.account().device().device_id()))
    })
    .unwrap();
    devices::revoke_device_core(&a.state, b_hex).unwrap();
    let err = publish_identity_core(&b.state, None)
        .expect_err("revocation before first publish must be detected");
    assert_eq!(err, "device revoked");
    assert!(b.state.app_data.lock().unwrap().device_revoked);
}

/// 新端末の公開が失敗して公開カウンタだけが進んでも、その後の本物の解除を
/// 見逃さない(リンク基準版は公開失敗の試行回数とは別)。
#[test]
fn e2e_failed_publish_attempts_then_revocation_still_detected() {
    let node = start_node();
    let a = device("linkfail-a", &node);
    let _a_hex = create_account(&a, &node, "LinkFail");
    let b = device("linkfail-b", &node);
    link_device_confirm_only(&a, &b);
    let local_before = b.state.app_data.lock().unwrap().device_list_version;
    // 到達できないノードだけにして公開を 2 回失敗させる(版の前進だけが起きる)。
    with_app_data(&b.state, |d| d.nodes = vec!["127.0.0.1:1".into()]).unwrap();
    for _ in 0..2 {
        assert!(publish_identity_core(&b.state, None).is_err());
    }
    {
        let bd = b.state.app_data.lock().unwrap();
        assert_eq!(bd.own_dl_published, 0, "published version must remain unset");
        assert!(
            bd.device_list_version >= local_before + 2,
            "failed publish attempts must advance the local publish counter"
        );
    }
    with_app_data(&b.state, |d| d.nodes = vec![node.clone()]).unwrap();
    let b_hex = with_client(&b.state, |c| {
        Ok(hex_encode(&c.account().device().device_id()))
    })
    .unwrap();
    devices::revoke_device_core(&a.state, b_hex).unwrap();
    let err = publish_identity_core(&b.state, None)
        .expect_err("genuine revocation must be detected after failed publish attempts");
    assert_eq!(err, "device revoked");
    assert!(b.state.app_data.lock().unwrap().device_revoked);
}

/// 端末リンク転送の再送は、対象端末が自分の端末一覧に残っているときだけ行う。
#[test]
fn pending_link_transfer_is_not_resent_after_device_registration_is_lost() {
    let node = start_node();
    let a = device("linkrega", &node);
    let j = device("linkregj", &node);
    let _a_hex = create_account(&a, &node, "LinkRegA");

    let code = devices::link_join_start_core(&j.state).unwrap();
    devices::link_accept_start_core(&a.state, code).unwrap();
    let mut verified = false;
    for _ in 0..20 {
        let js = devices::link_join_poll_core(&j.state).unwrap();
        let as_ = devices::link_accept_poll_core(&a.state).unwrap();
        if js.phase == "verify" && as_.phase == "verify" {
            verified = true;
            break;
        }
    }
    assert!(verified);
    let forced = |_state: &AppState, _node: &str, _master: &[u8; 32], _blob: &[u8], _route: NetRoute| {
        Err("forced deposit failure".to_string())
    };
    assert_eq!(
        devices::link_accept_confirm_core_with(&a.state, forced).unwrap_err(),
        devices::LINK_TRANSFER_DEPOSIT_FAILED
    );
    let device_hex = a
        .state
        .app_data
        .lock()
        .unwrap()
        .pending_link_transfers
        .first()
        .map(|p| p.device_hex.clone())
        .expect("pending transfer");
    // 端末リストの競合(merge_devices)でリンク直後の登録が外れた状態を再現する。
    with_app_data(&a.state, |d| {
        d.own_devices.retain(|o| o.device_hex != device_hex);
        if let Some(p) = d
            .pending_link_transfers
            .iter_mut()
            .find(|p| p.device_hex == device_hex)
        {
            p.last_attempt = 0;
        }
    })
    .unwrap();
    devices::process_pending_link_transfers(&a.state);
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .pending_link_transfers
            .iter()
            .all(|p| p.device_hex != device_hex),
        "登録のない端末への転送 pending は残さない"
    );
    for _ in 0..3 {
        assert_ne!(
            devices::link_join_poll_core(&j.state).unwrap().phase,
            "ready",
            "登録を失った端末へ root entropy を再送しない"
        );
    }
}

/// 端末リンク転送の deposit 直前チェックは、スナップショット後の変化
/// (pending の消失・端末解除・世代切り替え)を検出して預け入れを中止する。
#[test]
fn pending_link_transfer_rechecks_state_immediately_before_deposit() {
    let node = start_node();
    let a = device("linkrace", &node);
    create_account(&a, &node, "LinkRace");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let fake = listener.local_addr().unwrap().to_string();
    let (accepted_tx, accepted_rx) = std::sync::mpsc::channel::<()>();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_server = std::sync::Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        while !stop_server.load(std::sync::atomic::Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = accepted_tx.send(());
                    drop(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    let device_hex = "ab".repeat(16);
    let install_pending = |state: &AppState| {
        with_app_data(state, |d| {
            if !d.own_devices.iter().any(|o| o.device_hex == device_hex) {
                d.own_devices.push(OwnDevice {
                    device_hex: device_hex.clone(),
                    vk_hex: String::new(),
                    ikx_hex: String::new(),
                    pq_hex: String::new(),
                    added: 1,
                    added_version: 0,
                    published_version: 0,
                    label: String::new(),
                });
            }
            d.pending_link_transfers.push(PendingLinkTransfer {
                node: fake.clone(),
                master: Zeroizing::new([7u8; 32]),
                blob: vec![1, 2, 3],
                extra_blobs: Vec::new(),
                device_hex: device_hex.clone(),
                started: now(),
                last_attempt: 0,
            });
        })
        .unwrap();
    };

    // pending がスナップショット後に消えたら預け入れない。
    install_pending(&a.state);
    devices::process_pending_link_transfers_with_hook(&a.state, || {
        if let Ok(mut d) = a.state.app_data.lock() {
            d.pending_link_transfers.clear();
        }
    });
    assert!(
        accepted_rx.try_recv().is_err(),
        "pending が無くなったら deposit 前に中断する"
    );

    // スナップショット後に端末が解除されたら預け入れない。
    install_pending(&a.state);
    devices::process_pending_link_transfers_with_hook(&a.state, || {
        if let Ok(mut d) = a.state.app_data.lock() {
            d.device_revoked = true;
        }
    });
    assert!(
        accepted_rx.try_recv().is_err(),
        "解除済みになったら deposit 前に中断する"
    );
    with_app_data(&a.state, |d| {
        d.device_revoked = false;
        d.pending_link_transfers.clear();
    })
    .unwrap();

    // スナップショット後に世代が進んだら預け入れない。
    install_pending(&a.state);
    devices::process_pending_link_transfers_with_hook(&a.state, || {
        crate::bump_session(&a.state);
    });
    assert!(
        accepted_rx.try_recv().is_err(),
        "世代が切り替わったら deposit 前に中断する"
    );
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = server.join();
}

/// ロックは端末リンク参加側の秘密を含む一時状態も破棄する。
#[test]
fn lock_discards_link_join_state() {
    let node = start_node();
    let j = device("joinlock", &node);
    let _code = devices::link_join_start_core(&j.state).unwrap();
    assert!(j.state.link_join.lock().unwrap().is_some());
    crate::lock_app_core(&j.state);
    assert!(
        j.state.link_join.lock().unwrap().is_none(),
        "ロック後に JoinState を残さない"
    );
    assert!(
        devices::link_join_poll_core(&j.state).is_err(),
        "ロック解除なしにリンクを継続できない"
    );
}

/// 端末リンク転送の共有秘密は、アプリデータの CBOR 往復で正しく保たれる。
/// 返り値・中間ツリーが Zeroizing であることは型で強制する。
#[test]
fn pending_link_transfer_master_survives_secret_cbor_roundtrip() {
    let mut d = AppData::new();
    let master = [0x5au8; 32];
    d.pending_link_transfers.push(PendingLinkTransfer {
        node: "127.0.0.1:1".into(),
        master: Zeroizing::new(master),
        blob: vec![1, 2, 3, 4],
        extra_blobs: Vec::new(),
        device_hex: "aa".repeat(16),
        started: 10,
        last_attempt: 20,
    });
    let encoded = app_data_to_cbor(&d);
    let back = app_data_from_cbor(&encoded[..]);
    let got = back
        .pending_link_transfers
        .first()
        .expect("pending link transfer");
    assert_eq!(*got.master, master);
    assert_eq!(got.blob, vec![1, 2, 3, 4]);
}

/// 投稿の定期再公開は、検証済みバイトを得た後の最初の put 直前に世代を再検査する。
#[test]
fn post_refresh_generation_boundary_blocks_first_put() {
    let node = start_node();
    let a = device("postrefreshgen", &node);
    let _a_hex = create_account(&a, &node, "PostRefreshGen");
    social::publish_post_core(&a.state, "延長する投稿", vec![]).unwrap();
    let flipped = std::sync::atomic::AtomicBool::new(false);
    let err = refresh_own_posts_impl(&a.state, || {
        if !flipped.swap(true, std::sync::atomic::Ordering::SeqCst) {
            a.state
                .session_gen
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    })
    .unwrap_err();
    assert_eq!(err, social::ACCOUNT_SWITCHED);
}

/// 添付の定期再公開も、ネットワーク取得後の put 境界で世代を再検査する。
#[test]
fn media_refresh_generation_boundary_blocks_first_put() {
    let node = start_node();
    let a = device("mediarefreshgen", &node);
    let _a_hex = create_account(&a, &node, "MediaRefreshGen");
    let image = png();
    let r = media::upload_media_core(
        &a.state,
        format!("data:image/png;base64,{}", media::b64_encode(&image)),
    )
    .unwrap();
    with_app_data(&a.state, |d| media::remember_own_attachments(d, &[r])).unwrap();
    let gen = gen_of(&a.state);
    let flipped = std::sync::atomic::AtomicBool::new(false);
    let err = media::refresh_own_media_impl(&a.state, gen, || {
        if !flipped.swap(true, std::sync::atomic::Ordering::SeqCst) {
            a.state
                .session_gen
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    })
    .unwrap_err();
    assert_eq!(err, social::ACCOUNT_SWITCHED);
}

/// 事前の no-op 判定を両方が通過した並行いいねでも、確定側の再検査で 1 件だけになる。
#[test]
fn concurrent_duplicate_like_commits_once() {
    let node = start_node();
    let a = device("reactrace", &node);
    let _a_hex = create_account(&a, &node, "ReactRace");
    let target = social::publish_post_core(&a.state, "対象の投稿", vec![]).unwrap();
    let key = social::cached_key(&target);
    let before_len = a.state.app_data.lock().unwrap().timeline.len();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for _ in 0..2 {
            let state = &a.state;
            let key = key.clone();
            let barrier = barrier.clone();
            handles.push(s.spawn(move || {
                social::react_post_with_impl(state, key, "like".into(), None, move || {
                    barrier.wait();
                })
            }));
        }
        for h in handles {
            h.join().unwrap().unwrap();
        }
    });
    let d = a.state.app_data.lock().unwrap();
    assert!(social::reaction_on(&d, &key, true));
    assert_eq!(d.my_like_ops.iter().filter(|o| o.target == key).count(), 1);
    assert_eq!(
        d.timeline.len(),
        before_len + 1,
        "2 件目のいいね投稿は critical section 内の再検査で suppress される"
    );
}

/// 連絡先の mutation は stale な世代では行わず、同じ世代では確定できる。
#[test]
fn contact_mutation_generation_boundary() {
    let node = start_node();
    let a = device("contactgen", &node);
    let _a_hex = create_account(&a, &node, "ContactGen");
    let target = "44".repeat(32);
    with_app_data(&a.state, |d| {
        d.contacts.push(Contact {
            account_hex: target.clone(),
            display_name: "Target".into(),
            devices: Vec::new(),
            bio: String::new(),
            avatar: String::new(),
            follow: true,
            verified_fp: String::new(),
            profile_version: 0,
        });
    })
    .unwrap();

    let stale = gen_of(&a.state);
    a.state
        .session_gen
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        social::unfollow_account_core(&a.state, &target, stale).unwrap_err(),
        social::ACCOUNT_SWITCHED
    );
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .contacts
            .iter()
            .any(|c| c.account_hex == target && c.follow),
        "世代不一致ではフォロー状態を変更しない"
    );
    assert_eq!(
        social::remove_contact_core(&a.state, &target, stale).unwrap_err(),
        social::ACCOUNT_SWITCHED
    );
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .contacts
            .iter()
            .any(|c| c.account_hex == target),
        "世代不一致では連絡先を削除しない"
    );

    let gen = gen_of(&a.state);
    assert!(social::unfollow_account_core(&a.state, &target, gen).unwrap());
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .contacts
            .iter()
            .any(|c| c.account_hex == target && !c.follow)
    );
    assert_eq!(
        social::remove_contact_core(&a.state, &target, gen).unwrap(),
        (true, false)
    );
    assert!(
        !a.state
            .app_data
            .lock()
            .unwrap()
            .contacts
            .iter()
            .any(|c| c.account_hex == target)
    );
}


#[test]
fn e2e_mod_flags_from_revoked_device_stop_counting() {
    use kamelio_core::objects::ModTarget;
    let node = start_node();
    let author = device("modrev-author", &node);
    let flagger = device("modrev-flagger", &node);
    let flagger2 = device("modrev-flagger2", &node);
    let viewer = device("modrev-viewer", &node);
    let author_hex = create_account(&author, &node, "Author");
    let flagger_hex = create_account(&flagger, &node, "Flagger");
    create_account(&viewer, &node, "Viewer");
    add_contact_core(&viewer.state, &author_hex).unwrap();
    add_contact_core(&viewer.state, &flagger_hex).unwrap();

    // 同じアカウントの 2 台目からフラグを公開する。
    link_device_account(&flagger, &flagger2);
    assert_eq!(account_hex(&flagger2), flagger_hex);
    let flagger2_device = with_client(&flagger2.state, |c| {
        Ok(hex_encode(&c.account().device().device_id()))
    })
    .unwrap();

    let published = social::publish_post_core(&author.state, "端末解除の検査対象", Vec::new()).unwrap();
    let post_id = hex_to_32(&published.id).unwrap();
    let post_key = social::cached_key(&published);
    moderation::publish_mod_flag_core(&flagger2.state, ModTarget::post(post_id), 4, "revocation test").unwrap();

    let tl = fetch_timeline_core(&viewer.state).unwrap();
    let flagged = tl.iter().find(|p| p.key == post_key).expect("フラグ対象の投稿");
    assert_eq!(flagged.moderation.as_ref().map(|m| m.kind.as_str()), Some("post_flags"));
    let zombie_flag_key = viewer
        .state
        .app_data
        .lock()
        .unwrap()
        .mod_flags
        .iter()
        .find(|f| f.author_hex == flagger_hex && f.device_hex == flagger2_device)
        .map(|f| f.key.clone())
        .expect("revoked device flag key");

    // 署名した端末を解除すると、過去のフラグも集計から外れる。
    devices::revoke_device_core(&flagger.state, flagger2_device).unwrap();
    let tl = fetch_timeline_core(&viewer.state).unwrap();
    let unflagged = tl.iter().find(|p| p.key == post_key).expect("解除後の投稿");
    assert!(unflagged.moderation.is_none(), "解除端末の過去フラグで畳まない");
    assert!(!viewer
        .state
        .app_data
        .lock()
        .unwrap()
        .mod_flags
        .iter()
        .any(|f| f.author_hex == flagger_hex));

    // 次の同期ではノードに残る不変オブジェクトを 1 回だけ確かめ直し、
    // 現在の端末リスト版に紐づけて失敗を記憶する(毎ラウンドの再検証を防ぐ)。
    let _ = fetch_timeline_core(&viewer.state).unwrap();
    let zombie_key_bytes = hex_decode(&zombie_flag_key).unwrap();
    assert!(viewer
        .state
        .mod_flag_context_bad_keys
        .lock()
        .unwrap()
        .iter()
        .any(|(key, _)| *key == zombie_key_bytes));
}

#[test]
fn mod_list_stale_publish_completion_does_not_clear_newer_pending() {
    use kamelio_core::objects::ModTarget;
    let node = start_node();
    let a = device("modseq-a", &node);
    create_account(&a, &node, "Alice");
    let target = ModTarget::account([7u8; 32]);
    moderation::mod_list_update_core(&a.state, vec![target.clone()], Vec::new()).unwrap();
    moderation::mod_list_update_core(&a.state, Vec::new(), vec![target]).unwrap();
    let own_seq = with_client(&a.state, |c| Ok(c.own_mod_list().seq)).unwrap();
    assert!(own_seq >= 2);
    let gen = gen_of(&a.state);
    // 新版が未公開の状態を再現し、古い版の公開完了が後から届く競合を確かめる。
    with_app_data(&a.state, |d| {
        d.mod_list_pending_publish = true;
        d.last_mod_list_refresh = 0;
    })
    .unwrap();
    moderation::note_mod_list_published(&a.state, gen, own_seq - 1);
    {
        let d = a.state.app_data.lock().unwrap();
        assert!(d.mod_list_pending_publish, "古い公開完了で pending を消さない");
        assert_eq!(d.last_mod_list_refresh, 0, "古い公開完了で refresh 時刻を更新しない");
    }
    moderation::note_mod_list_published(&a.state, gen, own_seq);
    let d = a.state.app_data.lock().unwrap();
    assert!(!d.mod_list_pending_publish, "現行版の公開完了では pending を消す");
    assert!(d.last_mod_list_refresh > 0);
}

#[test]
fn e2e_moderation_cw_flags_modlist_and_generation_boundary() {
    use kamelio_core::objects::ModTarget;
    let node = start_node();
    let a = device("mod-a", &node);
    let b = device("mod-b", &node);
    let c = device("mod-c", &node);
    let d = device("mod-d", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    let c_hex = create_account(&c, &node, "Carol");
    let d_hex = create_account(&d, &node, "Dave");
    add_contact_core(&b.state, &a_hex).unwrap();
    add_contact_core(&b.state, &c_hex).unwrap();
    add_contact_core(&b.state, &d_hex).unwrap();

    // CW つき投稿は表示時に「cw」の折りたたみ判定になる。
    social::publish_post_with_cw(
        &a.state,
        "刺激の強い画像の説明",
        Vec::new(),
        None,
        None,
        Some("閲覧注意テスト".into()),
    )
    .unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    let cw_post = tl.iter().find(|p| p.body.contains("刺激")).expect("CW 投稿");
    assert_eq!(cw_post.moderation.as_ref().map(|m| m.kind.as_str()), Some("cw"));
    assert_eq!(cw_post.moderation.as_ref().and_then(|m| m.text.as_deref()), Some("閲覧注意テスト"));

    // CW の無い投稿への信頼集合内フラグは、閾値 1 で post_flags 折りたたみになる。
    let plain_published = social::publish_post_with_cw(&a.state, "通常の投稿", Vec::new(), None, None, None).unwrap();
    let plain = plain_published.cached.clone();
    let plain_key = social::cached_key(&plain);
    let tl = fetch_timeline_core(&b.state).unwrap();
    let plain = tl.iter().find(|p| p.key == plain_key).expect("通常投稿").clone();
    assert!(plain.moderation.is_none());
    let post_id = hex_to_32(&plain.id).unwrap();
    moderation::publish_mod_flag_core(&c.state, ModTarget::post(post_id), 4, "test").unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    let flagged = tl.iter().find(|p| p.key == plain_key).expect("フラグ対象");
    let m = flagged.moderation.as_ref().expect("フラグ折りたたみ");
    assert_eq!(m.kind, "post_flags");
    assert_eq!(m.count, 1);
    assert!(m.categories.contains(&4));

    // アカウントフラグは信頼集合内の異なる 2 人からそろって初めて畳まれる。
    // 1 人だけでは表示され、2 人目で count=2 の account_flags になる。
    let third_published = social::publish_post_with_cw(&a.state, "三番目の投稿", Vec::new(), None, None, None).unwrap();
    let third_key = social::cached_key(&third_published.cached);
    moderation::publish_mod_flag_core(&c.state, ModTarget::account(hex_to_account(&a_hex).unwrap()), 1, "first").unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    let third = tl.iter().find(|p| p.key == third_key).expect("三番目の投稿");
    assert!(third.moderation.is_none(), "1 件目だけではアカウントフラグで畳まない");
    moderation::publish_mod_flag_core(&d.state, ModTarget::account(hex_to_account(&a_hex).unwrap()), 1, "second").unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    let third = tl.iter().find(|p| p.key == third_key).expect("三番目の投稿");
    let m = third.moderation.as_ref().expect("2 件でアカウントフラグ折りたたみ");
    assert_eq!(m.kind, "account_flags");
    assert_eq!(m.count, 2);
    assert!(m.categories.contains(&1));

    // 購読中 ModList の account 対象は投稿を隠し、del で再表示される。
    let account = hex_to_account(&a_hex).unwrap();
    moderation::mod_list_update_core(&c.state, vec![ModTarget::account(account)], Vec::new()).unwrap();
    {
        let mut d = b.state.app_data.lock().unwrap();
        d.mod_list_subscriptions.push(c_hex.clone());
    }
    crate::persist_vault(&b.state).unwrap();
    assert!(moderation::sync_subscribed_mod_lists(&b.state).unwrap());
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(!tl.iter().any(|p| p.author == a_hex), "ModList 掲載中は隠れる");
    moderation::mod_list_update_core(&c.state, Vec::new(), vec![ModTarget::account(account)]).unwrap();
    assert!(moderation::sync_subscribed_mod_lists(&b.state).unwrap());
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(tl.iter().any(|p| p.author == a_hex), "del 後は再表示される");

    // 世代境界: 永続化のあと最初の put の前に世代が進むと、公開操作は拒否され、
    // ローカルのフラグ一覧も変わらない。
    let before = gen_of(&c.state);
    let flags_before = c.state.app_data.lock().unwrap().own_mod_flags.clone();
    let err = moderation::publish_mod_flag_core_with_hook(&c.state, ModTarget::post(post_id), 1, "", || {
        c.state
            .session_gen
            .store(before + 1, std::sync::atomic::Ordering::SeqCst);
    })
    .expect_err("世代をまたいだ公開は拒否される");
    assert_eq!(err, social::ACCOUNT_SWITCHED);
    assert_eq!(
        c.state.app_data.lock().unwrap().own_mod_flags,
        flags_before,
        "失敗した公開でローカルのフラグ一覧を変更しない"
    );
}

/// リンク済みの端末の間でいいねの状態が収束する: 片方でつけたいいねは同期で
/// もう片方にも反映され、重ねていいねできない。端末をまたいだ操作は新しいものが勝つ。
#[test]
fn reactions_converge_across_linked_devices() {
    let node = start_node();
    let a = device("reactlinka", &node);
    let j = device("reactlinkj", &node);
    let _a_hex = create_account(&a, &node, "ReactLink");
    link_device_account(&a, &j);

    // A の投稿を J が見えるように同期する。
    let post = social::publish_post_core(&a.state, "リンクのテスト", vec![]).unwrap();
    let key = social::cached_key(&post);
    let tl_j = fetch_timeline_core(&j.state).unwrap();
    let seen = tl_j.iter().find(|p| p.key == key).expect("J に投稿が届く");
    assert!(!seen.liked);

    // A でいいね → J の同期で liked になる。
    social::react_post_core(&a.state, key.clone(), "like".into()).unwrap();
    let tl_j = fetch_timeline_core(&j.state).unwrap();
    let seen = tl_j.iter().find(|p| p.key == key).expect("J に投稿が届く");
    assert!(seen.liked, "別端末のいいねが同期で反映される");
    assert!(social::reaction_on(&j.state.app_data.lock().unwrap(), &key, true));

    // J では重ねていいねできない(投稿は増えない)。
    let before = j.state.app_data.lock().unwrap().timeline.len();
    social::react_post_core(&j.state, key.clone(), "like".into()).unwrap();
    assert_eq!(
        j.state.app_data.lock().unwrap().timeline.len(),
        before,
        "収束済みのいいねは no-op"
    );

    // 端末をまたいだ操作は新しいものが勝つ: 時刻を分けて J で取り消し → A に反映。
    std::thread::sleep(std::time::Duration::from_millis(1100));
    social::react_post_core(&j.state, key.clone(), "unlike".into()).unwrap();
    let tl_a = fetch_timeline_core(&a.state).unwrap();
    let seen = tl_a.iter().find(|p| p.key == key).expect("A で自分の投稿");
    assert!(!seen.liked, "別端末の取り消しが新しい操作として勝つ");

    // 逆方向: A で付け直し → J に反映される。
    std::thread::sleep(std::time::Duration::from_millis(1100));
    social::react_post_core(&a.state, key.clone(), "like".into()).unwrap();
    let tl_j = fetch_timeline_core(&j.state).unwrap();
    let seen = tl_j.iter().find(|p| p.key == key).expect("J に投稿が届く");
    assert!(seen.liked, "付け直しも端末をまたいで収束する");
}

/// 引用リポストは端末間同期で自分の「リポストした」状態に化けない。
/// merge_own_reaction_ops が引用の rp: を操作として拾うと、別端末でリポスト数と
/// ボタンの状態が誤っていた。
#[test]
fn quotes_do_not_become_reposts_across_linked_devices() {
    let node = start_node();
    let a = device("quotelinka", &node);
    let j = device("quotelinkj", &node);
    let _a_hex = create_account(&a, &node, "QuoteLink");
    link_device_account(&a, &j);

    // A の投稿を引用する(本文つきの rp: — 引用)。
    let post = social::publish_post_core(&a.state, "引用される投稿", vec![]).unwrap();
    let key = social::cached_key(&post);
    social::publish_post_core(
        &a.state,
        "引用の本文",
        vec![format!("{}{key}", social::REF_REPOST)],
    )
    .unwrap();

    // J への同期の後でも、リポストの操作は記録されず数にも入らない。
    let tl_j = fetch_timeline_core(&j.state).unwrap();
    let seen = tl_j.iter().find(|p| p.key == key).expect("J に投稿が届く");
    assert!(!seen.reposted, "引用はリポストした状態に化けない");
    assert_eq!(seen.repost_count, 0, "引用はリポスト数に入らない");
    assert!(
        !social::reaction_on(&j.state.app_data.lock().unwrap(), &key, false),
        "リポストの操作として記録されない"
    );

    // 素のリポストは従来どおり端末間で収束する。
    social::react_post_core(&a.state, key.clone(), "repost".into()).unwrap();
    let tl_j = fetch_timeline_core(&j.state).unwrap();
    let seen = tl_j.iter().find(|p| p.key == key).expect("J に投稿が届く");
    assert!(seen.reposted, "素のリポストは収束する");
}

/// リンク済み端末の間で投票が収束し、新しい投票が古い投票を上書きする。
#[test]
fn votes_converge_across_linked_devices() {
    let node = start_node();
    let a = device("votelinka", &node);
    let j = device("votelinkj", &node);
    let _a_hex = create_account(&a, &node, "VoteLink");
    link_device_account(&a, &j);

    let poll = kamelio_core::objects::Poll {
        options: vec!["甲".into(), "乙".into(), "丙".into()],
        end: now() + 86400,
        multi: false,
    };
    let post = social::publish_poll_post_core(&a.state, "投票のテスト", poll).unwrap();
    let key = social::cached_key(&post);
    let tl_j = fetch_timeline_core(&j.state).unwrap();
    assert!(tl_j.iter().any(|p| p.key == key && p.poll.is_some()));

    social::vote_post_core(&a.state, key.clone(), vec![0]).unwrap();
    let tl_j = fetch_timeline_core(&j.state).unwrap();
    let seen = tl_j.iter().find(|p| p.key == key).expect("J に届く");
    assert_eq!(seen.poll.as_ref().unwrap().my_votes, vec![0]);
    assert_eq!(seen.poll.as_ref().unwrap().counts, vec![1, 0, 0]);

    std::thread::sleep(std::time::Duration::from_millis(1100));
    social::vote_post_core(&j.state, key.clone(), vec![2]).unwrap();
    let tl_a = fetch_timeline_core(&a.state).unwrap();
    let seen = tl_a.iter().find(|p| p.key == key).expect("A で自分の投稿");
    let poll = seen.poll.as_ref().unwrap();
    assert_eq!(poll.my_votes, vec![2], "別端末の新しい投票が勝つ");
    assert_eq!(poll.counts, vec![0, 0, 1]);
    assert_eq!(poll.total, 1, "1 アカウント 1 票だけ数える");
}

/// 連番だけを変えた参照で投票しても、実際に見つけた投稿の canonical key を
/// 公開する投票参照に使う。
#[test]
fn vote_reference_uses_canonical_post_key() {
    let node = start_node();
    let a = device("votecanon", &node);
    let _ = create_account(&a, &node, "VoteCanon");
    let poll = kamelio_core::objects::Poll {
        options: vec!["甲".into(), "乙".into()],
        end: now() + 86400,
        multi: false,
    };
    let post = social::publish_poll_post_core(&a.state, "canonical のテスト", poll).unwrap();
    let key = social::cached_key(&post);
    let parsed = social::parse_post_key(&key).unwrap();
    let wrong_seq_key = social::post_key_str(
        &hex_encode(&parsed.author),
        &hex_encode(&parsed.device),
        parsed.key_seq + 1,
        &hex_encode(&parsed.post_id),
    );
    social::vote_post_core(&a.state, wrong_seq_key.clone(), vec![0]).unwrap();
    let d = a.state.app_data.lock().unwrap();
    let op = d.my_vote_ops.iter().find(|o| o.target == key).expect("投票操作");
    assert_eq!(op.target, key, "操作の対象は実際の投稿の canonical key");
    let vote_post = d
        .timeline
        .iter()
        .find(|p| social::cached_key(p) == op.post_key)
        .expect("投票投稿");
    assert!(
        vote_post
            .refs
            .iter()
            .any(|r| r == &format!("{}{}:0", social::REF_VOTE, key)),
        "公開参照も canonical key"
    );
    assert!(
        !vote_post
            .refs
            .iter()
            .any(|r| r.contains(&wrong_seq_key)),
        "連番を変えた入力キーは公開しない"
    );
}

/// 投票投稿を削除すると取消しになり、1 つ前の有効な投票へ戻る。
#[test]
fn vote_deletion_falls_back_to_previous_vote() {
    let node = start_node();
    let a = device("votedel", &node);
    let _ = create_account(&a, &node, "VoteDelete");
    let poll = kamelio_core::objects::Poll {
        options: vec!["甲".into(), "乙".into(), "丙".into()],
        end: now() + 86400,
        multi: false,
    };
    let post = social::publish_poll_post_core(&a.state, "削除のテスト", poll).unwrap();
    let key = social::cached_key(&post);
    social::vote_post_core(&a.state, key.clone(), vec![0]).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    social::vote_post_core(&a.state, key.clone(), vec![1]).unwrap();
    let latest_vote_key = {
        let d = a.state.app_data.lock().unwrap();
        d.my_vote_ops
            .iter()
            .filter(|o| o.target == key)
            .max_by(|x, y| (x.at, x.seq, x.dev.as_str()).cmp(&(y.at, y.seq, y.dev.as_str())))
            .expect("新しい投票")
            .post_key
            .clone()
    };
    extras::delete_post_core(&a.state, latest_vote_key).unwrap();
    let tl = fetch_timeline_core(&a.state).unwrap();
    let seen = tl.iter().find(|p| p.key == key).expect("投票つき投稿");
    let poll = seen.poll.as_ref().unwrap();
    assert_eq!(poll.my_votes, vec![0], "削除した投票は取消しになり 1 つ前へ戻る");
    assert_eq!(poll.counts, vec![1, 0, 0]);
    assert_eq!(poll.total, 1);
}

/// 投票の取り消しは、対象に投じた自分の投票を全部取り消す(1 つ前に戻るのではなく)。
#[test]
fn withdraw_vote_removes_all_own_votes() {
    let node = start_node();
    let a = device("votewith", &node);
    let _ = create_account(&a, &node, "VoteWithdraw");
    let poll = kamelio_core::objects::Poll {
        options: vec!["甲".into(), "乙".into(), "丙".into()],
        end: now() + 86400,
        multi: false,
    };
    let post = social::publish_poll_post_core(&a.state, "取消しのテスト", poll).unwrap();
    let key = social::cached_key(&post);
    social::vote_post_core(&a.state, key.clone(), vec![0]).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    social::vote_post_core(&a.state, key.clone(), vec![1]).unwrap();
    extras::withdraw_vote_core(&a.state, &key).unwrap();
    let tl = fetch_timeline_core(&a.state).unwrap();
    let seen = tl.iter().find(|p| p.key == key).expect("投票つき投稿");
    let poll = seen.poll.as_ref().unwrap();
    assert!(poll.my_votes.is_empty(), "取り消しで自分の投票は残らない");
    assert_eq!(poll.counts, vec![0, 0, 0]);
    assert_eq!(poll.total, 0);
    // もう一度取り消そうとしても、取り消す投票が無い。
    assert!(extras::withdraw_vote_core(&a.state, &key).is_err());
    // 取り消したあと再投票できる。
    social::vote_post_core(&a.state, key.clone(), vec![2]).unwrap();
    let tl = fetch_timeline_core(&a.state).unwrap();
    let seen = tl.iter().find(|p| p.key == key).expect("投票つき投稿");
    assert_eq!(seen.poll.as_ref().unwrap().my_votes, vec![2]);
}

/// 対象ごとの操作の枠(4 件)を超えて投票し直したあとも、取り消しは
/// キャッシュにある自分の票をすべて消す。古い票が復活したり、
/// 二度と取り消せなくなったりしない。
#[test]
fn withdraw_vote_after_many_revotes_removes_everything() {
    let node = start_node();
    let a = device("votew5", &node);
    let _ = create_account(&a, &node, "VoteWithdraw5");
    let poll = kamelio_core::objects::Poll {
        options: vec!["甲".into(), "乙".into(), "丙".into()],
        end: now() + 86400,
        multi: false,
    };
    let post = social::publish_poll_post_core(&a.state, "投票し直しのテスト", poll).unwrap();
    let key = social::cached_key(&post);
    // 5 回投票し直す(操作の枠 4 件を 1 件超える)。
    for choice in [0u32, 1, 2, 0, 1] {
        social::vote_post_core(&a.state, key.clone(), vec![choice]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
    }
    social::vote_post_core(&a.state, key.clone(), vec![2]).unwrap();
    extras::withdraw_vote_core(&a.state, &key).unwrap();
    let tl = fetch_timeline_core(&a.state).unwrap();
    let seen = tl.iter().find(|p| p.key == key).expect("投票つき投稿");
    let poll = seen.poll.as_ref().unwrap();
    assert!(
        poll.my_votes.is_empty(),
        "枠を超えた投票し直しのあとも、取り消しで自分の投票は残らない"
    );
    assert_eq!(poll.total, 0);
    // 操作の記録が削除済みで占有されていない(取り消し不能に陥らない)。
    {
        let d = a.state.app_data.lock().unwrap();
        assert!(
            !d.my_vote_ops
                .iter()
                .any(|o| social::identity_of_post_key(&o.target) == social::identity_of_post_key(&key)),
            "削除済みの操作は ops から除かれる"
        );
    }
    assert!(extras::withdraw_vote_core(&a.state, &key).is_err());
}

/// タイムラインのキャッシュから古い投票の投稿が押し出され、操作の記録も最新 4 件しか
/// 残っていなくても、取り消しはノードに残る自分の過去投稿から古い票を探して全部消す。
#[test]
fn withdraw_vote_recovers_old_votes_evicted_from_timeline_cache() {
    let node = start_node();
    let a = device("voteevict", &node);
    let _ = create_account(&a, &node, "VoteEvict");
    let poll = kamelio_core::objects::Poll {
        options: vec!["甲".into(), "乙".into(), "丙".into()],
        end: now() + 86400,
        multi: false,
    };
    let post = social::publish_poll_post_core(&a.state, "押し出された票のテスト", poll).unwrap();
    let key = social::cached_key(&post);
    for choice in [0u32, 1, 2, 0, 1, 2] {
        social::vote_post_core(&a.state, key.clone(), vec![choice]).unwrap();
    }
    // 投票の投稿をローカルのタイムラインから消す(操作の記録は最新 4 件だけ残る)。
    a.state
        .app_data
        .lock()
        .unwrap()
        .timeline
        .retain(|p| !p.refs.iter().any(|r| r.starts_with(social::REF_VOTE)));
    extras::withdraw_vote_core(&a.state, &key).unwrap();
    // ノードから同期し直しても、古い票が残っていない。
    let tl = fetch_timeline_core(&a.state).unwrap();
    let seen = tl.iter().find(|p| p.key == key).expect("投票つき投稿");
    let poll = seen.poll.as_ref().unwrap();
    assert!(poll.my_votes.is_empty(), "古い票も全部取り消される");
    assert_eq!(poll.total, 0);
}

/// 削除の通知が投票の通知より先に処理されても、対象が未知のうちは捨てずに
/// 試し直し、投票が届いたあとで取消しが効く(通知の届く順序は決まっていない)。
#[test]
fn deletion_notice_before_vote_applies_immediately() {
    let node = start_node();
    let a = device("delrace-a", &node);
    let b = device("delrace-b", &node);
    let _a_hex = create_account(&a, &node, "DelRaceA");
    let _b_hex = create_account(&b, &node, "DelRaceB");
    let poll = kamelio_core::objects::Poll {
        options: vec!["甲".into(), "乙".into()],
        end: now() + 86400,
        multi: false,
    };
    let post = social::publish_poll_post_core(&a.state, "削除レース", poll).unwrap();
    let poll_key = social::cached_key(&post);
    // B が投票してすぐ取り消す(削除)。通知はどちらも A のメールボックスに入るが、
    // A はまだ読まない。投票には対象が手元に要るので、まず投稿を開いて取得する。
    assert!(social::get_post_core(&b.state, poll_key.clone()).unwrap().is_some());
    social::vote_post_core(&b.state, poll_key.clone(), vec![0]).unwrap();
    let vote_key = {
        let d = b.state.app_data.lock().unwrap();
        d.my_vote_ops
            .iter()
            .find(|o| o.target == poll_key)
            .expect("投票操作")
            .post_key
            .clone()
    };
    let vk_hex = with_client(&b.state, |c| {
        Ok(hex_encode(&c.account().device().verifying_key().to_bytes()))
    })
    .unwrap();
    extras::delete_post_core(&b.state, vote_key.clone()).unwrap();
    // 削除の投稿(B の連鎖にある正本)のキーを特定する。
    let tomb_key = {
        let d = b.state.app_data.lock().unwrap();
        let tomb = d
            .timeline
            .iter()
            .find(|p| p.refs.iter().any(|r| r == &format!("{}{}", social::REF_DELETE, vote_key)))
            .expect("削除の投稿");
        social::cached_key(tomb)
    };
    // A の待ち行列に削除の通知「だけ」を手で入れて、投票より先に確かめる。
    extras::queue_claims(
        &mut a.state.app_data.lock().unwrap(),
        vec![social::Claim::Notice(tomb_key.clone(), vk_hex.clone())],
    );
    let _ = social::process_claims(&a.state);
    // 著者一致の削除は対象の到着を待たず即座に記録される(届く順序に関わらず
    // 取消しが効く)。対象未知での試し直しは要らない。
    let vote_id = social::identity_of_post_key(&vote_key);
    {
        let d = a.state.app_data.lock().unwrap();
        assert!(
            !d.pending_claims.iter().any(|c| matches!(c, social::Claim::Notice(k, _) if *k == tomb_key)),
            "削除の通知は確かめた時点で適用される(待ち行列に残らない)"
        );
        assert!(
            social::is_inbound_deleted(&d, &vote_id),
            "削除の対象は記録される(対象未知なら投機的レーン)"
        );
    }
    // 投票の通知を通常どおり受け取る。削除が先に記録されているので、
    // 投票は inbound に入らない(復活しない)。
    poll_messages_core(&a.state).unwrap();
    for _ in 0..8 {
        if !social::process_claims(&a.state) {
            break;
        }
    }
    let d = a.state.app_data.lock().unwrap();
    assert!(
        !d.inbound.iter().any(|p| social::cached_identity(p) == vote_id),
        "取消し済みの投票は inbound に入らない"
    );
    let agg = social::aggregate(&d, &_a_hex);
    let info = social::post_info(&d, &post, &_a_hex, &agg);
    let poll = info.poll.as_ref().unwrap();
    assert_eq!(poll.total, 0, "削除が投票より先に届いても取消しは効く");
    assert_eq!(poll.counts, vec![0, 0]);
}

/// 通知で届いた投票は、対象が実在する poll と確かめられたものだけ inbound に残す。
#[test]
fn noticed_vote_to_non_poll_is_not_stored() {
    let node = start_node();
    let a = device("votefilter-a", &node);
    let b = device("votefilter-b", &node);
    let a_hex = create_account(&a, &node, "VoteFilterA");
    let _b_hex = create_account(&b, &node, "VoteFilterB");
    let normal = social::publish_post_core(&a.state, "投票ではない投稿", Vec::new()).unwrap();
    let normal_key = social::cached_key(&normal);
    let poll_obj = kamelio_core::objects::Poll {
        options: vec!["甲".into(), "乙".into()],
        end: now() + 86400,
        multi: false,
    };
    let poll_post = social::publish_poll_post_core(&a.state, "投票の投稿", poll_obj).unwrap();
    let poll_key = social::cached_key(&poll_post);
    for target in [&normal_key, &poll_key] {
        social::publish_post_core(
            &b.state,
            "",
            vec![format!("{}{target}:0", social::REF_VOTE)],
        )
        .unwrap();
    }
    poll_messages_core(&a.state).unwrap();
    let d = a.state.app_data.lock().unwrap();
    let has_vote_to = |target: &str| {
        d.inbound.iter().any(|p| {
            p.refs
                .iter()
                .any(|r| r.strip_prefix(social::REF_VOTE).is_some_and(|rest| rest.starts_with(&format!("{target}:"))))
        })
    };
    assert!(
        !has_vote_to(&normal_key),
        "poll を持たない投稿への投票は inbound に残さない"
    );
    assert!(has_vote_to(&poll_key), "実在する poll への正規投票は残る");
    let agg = social::aggregate(&d, &a_hex);
    let info = social::post_info(&d, &poll_post, &a_hex, &agg);
    assert_eq!(info.poll.as_ref().unwrap().counts, vec![1, 0]);
}

/// グループ除去: 配送に失敗しても悲観的 pending が残り、ノード復帰後の再配布で
/// 残ったメンバーに新しい名簿が伝播する(永続化と配布の間のクラッシュで伝播が
/// 永続的に失われる窓の修正)。
#[test]
fn group_removal_redistributes_after_delivery_failure() {
    let node = start_node();
    let a = device("grmcrash-a", &node);
    let b = device("grmcrash-b", &node);
    let c = device("grmcrash-c", &node);
    let _a_hex = create_account(&a, &node, "GraceA");
    let b_hex = create_account(&b, &node, "GraceB");
    let c_hex = create_account(&c, &node, "GraceC");
    // 3 人のグループ: A が作成者、B・C がメンバー。
    let gid = with_client(&a.state, |cl| Ok(cl.create_group())).unwrap();
    let ghex = hex_encode(&gid);
    for (dev, hex) in [(&b, &b_hex), (&c, &c_hex)] {
        invite_to_group_core(&a.state, ghex.clone(), hex.clone()).unwrap();
        poll_messages_core(&dev.state).unwrap();
        groups::accept_group_invite_core(&dev.state, &ghex).unwrap();
        poll_messages_core(&dev.state).unwrap();
        poll_messages_core(&a.state).unwrap();
    }
    // C にシードが行き渡った状態にする。
    poll_messages_core(&c.state).unwrap();
    poll_messages_core(&b.state).unwrap();

    // ノードを殺して配送も発見もできなくしてから B を外す。
    a.state.app_data.lock().unwrap().nodes = vec!["127.0.0.1:1".to_string()];
    groups::remove_member_core(&a.state, &gid, &hex_to_account(&b_hex).unwrap()).unwrap();
    // 除去は確定し、悲観的 pending が残る(ここでクラッシュしても再配布される)。
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .pending_seed_groups
            .iter()
            .any(|p| p.group_hex == ghex),
        "配送不能でも悲観的 pending が残る"
    );

    // ノード復帰 → 再配布 → C に新しい名簿(B 抜き)が届く。
    a.state.app_data.lock().unwrap().nodes = vec![node.clone()];
    for _ in 0..5 {
        process_pending_seed_distributions(&a.state);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    poll_messages_core(&c.state).unwrap();
    let c_members = with_client(&c.state, |cl| Ok(cl.group_members(&gid))).unwrap();
    assert_eq!(
        c_members.iter().filter(|m| m.account == hex_to_account(&b_hex).unwrap()).count(),
        0,
        "再配布で残ったメンバーに新しい名簿が伝播する"
    );
    assert!(
        !c_members.is_empty(),
        "C はグループに残っている"
    );
}

/// 通常の成功経路では除去後に pending が残らない(クリアされる)。
#[test]
fn group_removal_clears_pending_on_success() {
    let node = start_node();
    let a = device("grmclear-a", &node);
    let b = device("grmclear-b", &node);
    let _a_hex = create_account(&a, &node, "ClearA");
    let b_hex = create_account(&b, &node, "ClearB");
    let (gid, ghex) = accepted_group(&a, &b, &b_hex);
    groups::remove_member_core(&a.state, &gid, &hex_to_account(&b_hex).unwrap()).unwrap();
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .pending_seed_groups
            .iter()
            .all(|p| p.group_hex != ghex),
        "全部届いたら pending はクリアされる"
    );
}

#[test]
fn e2e_device_link_labels_and_rename() {
    let node = start_node();
    let a = device("a", &node);
    let j = device("j", &node);
    let _a_hex = create_account(&a, &node, "Alice");
    let a_dev_hex = with_client(&a.state, |c| Ok(hex_encode(&c.account().device().device_id()))).unwrap();

    // 既存端末に名前を付ける。
    devices::rename_device_core(&a.state, a_dev_hex.clone(), "デスクトップ".into()).unwrap();
    assert_eq!(a.state.app_data.lock().unwrap().this_device_label, "デスクトップ");

    // 新端末が名前付きでリンクを開始し、既存端末の verify 画面に peer_label と expires_at が届く。
    let code = devices::link_join_start_core_with_label(&j.state, Some("ノートPC".into())).unwrap();
    devices::link_accept_start_core(&a.state, code).unwrap();
    let mut saw_label = String::new();
    let mut saw_exp = 0u64;
    for _ in 0..20 {
        let js = devices::link_join_poll_core(&j.state).unwrap();
        let as_ = devices::link_accept_poll_core(&a.state).unwrap();
        if js.phase == "verify" && as_.phase == "verify" {
            saw_label = as_.peer_label;
            saw_exp = as_.expires_at;
            assert!(js.expires_at > 0);
            break;
        }
    }
    assert_eq!(saw_label, "ノートPC");
    assert!(saw_exp > 0);

    devices::link_accept_confirm_core(&a.state).unwrap();
    for _ in 0..20 {
        if devices::link_join_poll_core(&j.state).unwrap().phase == "ready" {
            break;
        }
    }
    devices::link_join_finish_core(&j.state, PASSWORD.into()).unwrap();

    // 双方が互いの名前と自分の名前を保持している。
    assert_eq!(j.state.app_data.lock().unwrap().this_device_label, "ノートPC");
    assert_eq!(j.state.app_data.lock().unwrap().own_devices.len(), 1);
    assert_eq!(j.state.app_data.lock().unwrap().own_devices[0].label, "デスクトップ");
    assert_eq!(a.state.app_data.lock().unwrap().own_devices.len(), 1);
    assert_eq!(a.state.app_data.lock().unwrap().own_devices[0].label, "ノートPC");

    // リンク済み端末の名前を変更でき、未知の端末 ID はエラーになる。
    let j_dev_hex = a.state.app_data.lock().unwrap().own_devices[0].device_hex.clone();
    devices::rename_device_core(&a.state, j_dev_hex, "サブノート".into()).unwrap();
    assert_eq!(a.state.app_data.lock().unwrap().own_devices[0].label, "サブノート");
    assert!(devices::rename_device_core(&a.state, "00".repeat(16), "x".into()).is_err());
}

#[test]
fn logout_account_verifies_password_and_removes_active_vault() {
    let node = start_node();
    let d = device("logout-test", &node);
    let _hex = create_account(&d, &node, "Alice");
    let vault_path = d.state.vault_path.lock().unwrap().clone();
    assert!(vault_path.exists());

    // パスワードが違うと拒否され、セッションと Vault は維持される。
    assert_eq!(
        crate::logout_account_core(&d.state, "wrong-password".into()).unwrap_err(),
        "wrong password"
    );
    assert!(vault_path.exists());
    assert!(d.state.client.lock().unwrap().is_some());

    // 正しいパスワードでログアウトすると Vault が削除され、メモリ上の秘密も消え、残アカウントなし(false)を返す。
    let has_remaining = crate::logout_account_core(&d.state, PASSWORD.into()).unwrap();
    assert!(!has_remaining);
    assert!(!vault_path.exists());
    assert!(d.state.client.lock().unwrap().is_none());
    assert!(d.state.password.lock().unwrap().is_none());
    assert!(d.state.entropy.lock().unwrap().is_none());

    // ロック済み状態では "locked" を返す。
    assert_eq!(
        crate::logout_account_core(&d.state, PASSWORD.into()).unwrap_err(),
        "locked"
    );
}

#[test]
fn e2e_linked_device_post_visible_to_others_and_survives_revoke() {
    let node = start_node();
    let a = device("a", &node);
    let b = device("b", &node);
    let j = device("j", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&b.state, &a_hex).unwrap();

    // A にスマホ端末 J をリンク(リンク直後の手動 publish は呼ばずに、J がそのまま投稿する)。
    let code = devices::link_join_start_core(&j.state).unwrap();
    devices::link_accept_start_core(&a.state, code).unwrap();
    for _ in 0..20 {
        let js = devices::link_join_poll_core(&j.state).unwrap();
        let as_ = devices::link_accept_poll_core(&a.state).unwrap();
        if js.phase == "verify" && as_.phase == "verify" {
            break;
        }
    }
    devices::link_accept_confirm_core(&a.state).unwrap();
    for _ in 0..20 {
        if devices::link_join_poll_core(&j.state).unwrap().phase == "ready" {
            break;
        }
    }
    devices::link_join_finish_core(&j.state, PASSWORD.into()).unwrap();

    // J がそのまま投稿しても、投稿前に端末リストが自動公開され、他ユーザー B のタイムラインに届く。
    let j_post = social::publish_post_core(&j.state, "スマホからの投稿", vec![]).unwrap();
    let tl_before = fetch_timeline_core(&b.state).unwrap();
    assert!(
        tl_before.iter().any(|p| p.body == "スマホからの投稿"),
        "linked device post should be visible to follower B"
    );

    // A が端末 J のリンクを解除する。
    devices::revoke_device_core(&a.state, j_post.device_hex.clone()).unwrap();

    // 解除後も、解除前の過去投稿は B のタイムラインとユーザーページに残る。
    let tl_after = fetch_timeline_core(&b.state).unwrap();
    assert!(
        tl_after.iter().any(|p| p.body == "スマホからの投稿"),
        "past post from retired device must remain visible after revoke"
    );
    let user_view = social::fetch_user_core(&b.state, a_hex).unwrap();
    assert!(
        user_view.posts.iter().any(|p| p.body == "スマホからの投稿"),
        "past post from retired device must remain visible on profile page"
    );

    // 解除後に J が追加投稿しても、max_sequence_exclusive 以上なので B には表示されない。
    let _forged_after = social::publish_post_core(&j.state, "解除後の投稿", vec![]).unwrap();
    let tl_final = fetch_timeline_core(&b.state).unwrap();
    assert!(
        !tl_final.iter().any(|p| p.body == "解除後の投稿"),
        "post made after revoke must be rejected"
    );
}

#[test]
fn e2e_mod_flag_retraction_policy_and_own_mod_list_sync() {
    let node = start_node();
    let a = device("mod-a", &node);
    let b = device("mod-b", &node);
    let c = device("mod-c", &node);
    let j = device("mod-j", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    let c_hex = create_account(&c, &node, "Carol");

    // B は A と C をフォロー。
    add_contact_core(&b.state, &a_hex).unwrap();
    add_contact_core(&b.state, &c_hex).unwrap();
    // A に端末 J をリンク。
    link_device_account(&a, &j);

    // A が自分の ModList に C を追加して公開 → 別端末 J が sync_own_mod_list で取り込める。
    let c_id = hex_to_account(&c_hex).unwrap();
    moderation::mod_list_update_core(
        &a.state,
        vec![kamelio_core::objects::ModTarget::account(c_id)],
        Vec::new(),
    )
    .unwrap();
    assert!(moderation::sync_own_mod_list(&j.state).unwrap());
    let j_targets = with_client(&j.state, |cl| Ok(cl.own_mod_list_targets())).unwrap();
    assert!(j_targets.contains_account(&c_id));

    // C が投稿し、A がフラグを付ける → B のタイムラインで折りたたまれる。
    let c_post = social::publish_post_core(&c.state, "テスト投稿", vec![]).unwrap();
    let post_id = hex_to_32(&c_post.id).unwrap();
    moderation::publish_mod_flag_core(
        &a.state,
        kamelio_core::objects::ModTarget::post(post_id),
        kamelio_core::objects::MOD_CATEGORY_SPAM,
        "spam",
    )
    .unwrap();
    assert_eq!(a.state.app_data.lock().unwrap().own_mod_flags.len(), 1);
    let tl1 = fetch_timeline_core(&b.state).unwrap();
    let p1 = tl1.iter().find(|p| p.id == c_post.id).expect("post visible");
    assert!(p1.moderation.is_some());

    // A がフラグを取り消す(MOD_CATEGORY_RETRACT) → 手元の一覧から消え、B の折りたたみも外れる。
    moderation::publish_mod_flag_core(
        &a.state,
        kamelio_core::objects::ModTarget::post(post_id),
        kamelio_core::objects::MOD_CATEGORY_RETRACT,
        "",
    )
    .unwrap();
    assert!(a.state.app_data.lock().unwrap().own_mod_flags.is_empty());
    let tl2 = fetch_timeline_core(&b.state).unwrap();
    let p2 = tl2.iter().find(|p| p.id == c_post.id).expect("post visible");
    assert!(p2.moderation.is_none(), "retracted flag should clear fold");
}

#[test]
fn e2e_public_following_and_followers_opt_in_and_opt_out() {
    let node = start_node();
    let alice = device("pf-alice", &node);
    let bob = device("pf-bob", &node);
    let viewer = device("pf-viewer", &node);
    let a_hex = create_account(&alice, &node, "Alice");
    let b_hex = create_account(&bob, &node, "Bob");
    let _v_hex = create_account(&viewer, &node, "Viewer");

    // Alice が Bob をフォローし、Bob からのフォロワー記録も手元に持つ。
    add_contact_core(&alice.state, &b_hex).unwrap();
    {
        let mut d = alice.state.app_data.lock().unwrap();
        d.followers.push(extras::Follower {
            account_hex: b_hex.clone(),
            name: "Bob".into(),
            at: now(),
        });
    }

    // 既定はオン(新しいアカウントは公開する状態で作られる)。
    {
        let d = alice.state.app_data.lock().unwrap();
        assert!(d.publish_following && d.publish_followers, "default is publishing");
    }
    // 両方オフにすると Viewer からはどちらも非公開(None)。
    extras::set_publish_follows_core(&alice.state, false, false, None).unwrap();
    let u0 = social::fetch_user_core(&viewer.state, a_hex.clone()).unwrap();
    assert!(u0.public_following.is_none());
    assert!(u0.public_followers.is_none());

    // フォロー中のみ公開(following=true, followers=false)。
    extras::set_publish_follows_core(&alice.state, true, false, None).unwrap();
    let u1 = social::fetch_user_core(&viewer.state, a_hex.clone()).unwrap();
    let f1 = u1.public_following.as_ref().expect("following published");
    assert_eq!(f1.len(), 1);
    assert_eq!(f1[0].account, b_hex);
    assert!(u1.public_followers.is_none());

    // 両方公開(following=true, followers=true)。
    extras::set_publish_follows_core(&alice.state, true, true, None).unwrap();
    let u2 = social::fetch_user_core(&viewer.state, a_hex.clone()).unwrap();
    assert_eq!(u2.public_following.as_ref().unwrap().len(), 1);
    let fr2 = u2.public_followers.as_ref().expect("followers published");
    assert_eq!(fr2.len(), 1);
    assert_eq!(fr2[0].account, b_hex);

    // 両方オフに戻すとノード上も非公開で上書きされる。
    extras::set_publish_follows_core(&alice.state, false, false, None).unwrap();
    let u3 = social::fetch_user_core(&viewer.state, a_hex.clone()).unwrap();
    assert!(u3.public_following.is_none());
    assert!(u3.public_followers.is_none());
}

/// フォロワー一覧の公開を有効にした端末とは別の端末がプロフィール拡張を出し直しても、
/// 公開設定と一覧が消えないこと(複数端末で片方の設定がもう片方を上書きしない)の確認。
#[test]
fn e2e_publish_follows_survives_other_device_republish() {
    let node = start_node();
    let alice = device("pfm-alice", &node);
    let alice2 = device("pfm-alice2", &node);
    let bob = device("pfm-bob", &node);
    let viewer = device("pfm-viewer", &node);
    let a_hex = create_account(&alice, &node, "Alice");
    let b_hex = create_account(&bob, &node, "Bob");
    let _v_hex = create_account(&viewer, &node, "Viewer");
    link_device_account(&alice, &alice2);

    // フォロワー記録はフォロー通知がアカウントの全端末に届くので両端末にある想定。
    for dev in [&alice, &alice2] {
        let mut d = dev.state.app_data.lock().unwrap();
        d.followers.push(extras::Follower {
            account_hex: b_hex.clone(),
            name: "Bob".into(),
            at: now(),
        });
    }

    // 端末 A で公開を有効化 → viewer から見える。
    extras::set_publish_follows_core(&alice.state, true, true, None).unwrap();
    let u1 = social::fetch_user_core(&viewer.state, a_hex.clone()).unwrap();
    assert!(u1.public_followers.is_some(), "published on device A");

    // 端末 B(設定が伝わっていない or リンク後に片方だけで変えた状態を再現するため明示的にoff)
    {
        let mut d = alice2.state.app_data.lock().unwrap();
        d.publish_following = false;
        d.publish_followers = false;
    }
    // 端末 B が関係ない変更(ヘッダーではなく再公開)で拡張を出し直す。
    extras::publish_profile_ext_core(&alice2.state).unwrap();

    // viewer から依然として見えること(端末 B の出し直しで消えない)。
    let u2 = social::fetch_user_core(&viewer.state, a_hex.clone()).unwrap();
    let fr = u2.public_followers.as_ref().unwrap_or_else(|| {
        panic!("republish from device B must not wipe the followers list")
    });
    assert_eq!(fr.len(), 1, "content should survive");
    assert_eq!(fr[0].account, b_hex);
}

/// フォロー・フォロー解除・フォロワーの変化がプロフィール拡張へ反映され、
/// 閲覧者が連絡先でない相手の名前もプロフィールから解決して表示できること。
#[test]
fn e2e_follow_lists_refresh_and_resolve_names() {
    let node = start_node();
    let alice = device("fr-alice", &node);
    let bob = device("fr-bob", &node);
    let viewer = device("fr-viewer", &node);
    let a_hex = create_account(&alice, &node, "Alice");
    let b_hex = create_account(&bob, &node, "Bob");
    let _v_hex = create_account(&viewer, &node, "Viewer");

    // フォローすると公開中のプロフィール拡張が更新され、相手の名前も解決される。
    add_contact_core(&alice.state, &b_hex).unwrap();
    extras::spawn_refresh_follows_if_published(&alice.state, None);
    assert!(!alice.state.app_data.lock().unwrap().profile_ext_dirty);
    let u = social::fetch_user_core(&viewer.state, a_hex.clone()).unwrap();
    let f = u.public_following.as_ref().expect("following published");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].account, b_hex);
    assert_eq!(f[0].name, "Bob", "連絡先でない相手の名前も表示名で出す");

    // フォロー解除で一覧から消える。
    let gen = gen_of(&alice.state);
    assert!(social::unfollow_account_core(&alice.state, &b_hex, gen).unwrap());
    extras::spawn_refresh_follows_if_published(&alice.state, None);
    let u = social::fetch_user_core(&viewer.state, a_hex.clone()).unwrap();
    assert!(u.public_following.as_ref().unwrap().is_empty());

    // フォロー通知を確かめるとフォロワー一覧も再公開される。
    add_contact_core(&bob.state, &a_hex).unwrap();
    social::send_follow_notice(
        &bob.state,
        gen_of(&bob.state),
        &hex_to_account(&a_hex).unwrap(),
    )
    .unwrap();
    poll_messages_core(&alice.state).unwrap();
    assert_eq!(alice.state.app_data.lock().unwrap().followers.len(), 1);
    let u = social::fetch_user_core(&viewer.state, a_hex.clone()).unwrap();
    let fr = u.public_followers.as_ref().expect("followers published");
    assert_eq!(fr.len(), 1);
    assert_eq!(fr[0].account, b_hex);
    assert_eq!(fr[0].name, "Bob");

    // 解除の通知でフォロワー一覧からも消える。
    social::send_unfollow_notice(
        &bob.state,
        gen_of(&bob.state),
        &hex_to_account(&a_hex).unwrap(),
    )
    .unwrap();
    poll_messages_core(&alice.state).unwrap();
    assert!(alice.state.app_data.lock().unwrap().followers.is_empty());
    let u = social::fetch_user_core(&viewer.state, a_hex).unwrap();
    assert!(u.public_followers.as_ref().unwrap().is_empty());
}

/// 再公開の印(profile_ext_dirty)が残っていれば、識別情報の再公開周期を待たずに
/// 自動再公開の処理がプロフィール拡張を出し直すこと。
#[test]
fn e2e_profile_ext_dirty_is_retried_by_republish() {
    let node = start_node();
    let alice = device("dirty-alice", &node);
    let bob = device("dirty-bob", &node);
    let viewer = device("dirty-viewer", &node);
    let a_hex = create_account(&alice, &node, "Alice");
    let b_hex = create_account(&bob, &node, "Bob");
    let _v_hex = create_account(&viewer, &node, "Viewer");

    add_contact_core(&alice.state, &b_hex).unwrap();
    // 直近の公開が失敗した等で、印だけが残っている状態を再現する。
    alice.state.app_data.lock().unwrap().profile_ext_dirty = true;
    run_republish(&alice.state);
    assert!(!alice.state.app_data.lock().unwrap().profile_ext_dirty);
    let u = social::fetch_user_core(&viewer.state, a_hex).unwrap();
    let f = u.public_following.expect("dirty flag triggers publish");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].account, b_hex);
}

/// ノードからプロフィール拡張を取得できない自分のプロフィールでは、手元の
/// フォロー一覧を表示する(ヘッダー・固定投稿と同じフォールバック)。
#[test]
fn e2e_self_profile_falls_back_to_local_follow_lists() {
    let node = start_node();
    let alice = device("fb-alice", &node);
    let bob = device("fb-bob", &node);
    let a_hex = create_account(&alice, &node, "Alice");
    let b_hex = create_account(&bob, &node, "Bob");
    add_contact_core(&alice.state, &b_hex).unwrap();
    {
        let mut d = alice.state.app_data.lock().unwrap();
        d.nodes.clear();
        d.discovered_nodes.clear();
    }
    let u = social::fetch_user_core(&alice.state, a_hex).unwrap();
    let f = u.public_following.expect("local fallback");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].account, b_hex);
    assert_eq!(f[0].name, "Bob");
}

#[test]
fn e2e_pdq_mod_list_subscription_and_policy_persistence() {
    let node = start_node();
    let curator = device("pdq-curator", &node);
    let viewer = device("pdq-viewer", &node);
    let curator_hex = create_account(&curator, &node, "Curator");
    let _viewer_hex = create_account(&viewer, &node, "Viewer");

    let pdq_a = [0x12u8; 32];
    let pdq_b = [0x34u8; 32];
    let pdq_a_hex = hex_encode(&pdq_a);
    let pdq_b_hex = hex_encode(&pdq_b);

    // キュレーターが PDQ ハッシュを ModList に追加・公開する。
    let changed = moderation::mod_list_update_core(
        &curator.state,
        vec![kamelio_core::objects::ModTarget::pdq(pdq_a)],
        Vec::new(),
    )
    .unwrap();
    assert!(changed);

    // 閲覧者が自分にも PDQ ハッシュを追加し、キュレーターの ModList を購読して同期する。
    moderation::mod_list_update_core(
        &viewer.state,
        vec![kamelio_core::objects::ModTarget::pdq(pdq_b)],
        Vec::new(),
    )
    .unwrap();
    {
        let mut d = viewer.state.app_data.lock().unwrap();
        d.mod_list_subscriptions.push(curator_hex.clone());
    }
    let synced = moderation::sync_subscribed_mod_lists(&viewer.state).unwrap();
    assert!(synced);

    // 自分の分と購読分の PDQ ハッシュが統合されて返る。
    let hashes = moderation::list_blocked_pdq_hashes_core(&viewer.state);
    assert_eq!(hashes, vec![pdq_a_hex.clone(), pdq_b_hex.clone()]);

    // 購読分の PDQ ハッシュが Vault CBOR 往復で消えずに復元されること。
    {
        let raw = {
            let d = viewer.state.app_data.lock().unwrap();
            app_data_to_cbor(&d)
        };
        let restored = app_data_from_cbor(&raw);
        let sub_state = restored
            .mod_list_states
            .iter()
            .find(|l| l.account_hex == curator_hex)
            .expect("subscribed mod list survives CBOR roundtrip");
        assert!(
            sub_state
                .targets
                .iter()
                .any(|(k, id)| k == "pdq" && id == &pdq_a_hex),
            "subscribed pdq target must survive Vault reload"
        );
    }

    // 2 本の巨大な PDQ リストがあっても、他の購読先の account/post は均等配分で守られる。
    {
        let mut states = vec![
            StoredModListState {
                account_hex: "aa".repeat(32),
                seq: 1,
                targets: (0..4096u32)
                    .map(|i| ("pdq".to_string(), format!("{i:064x}")))
                    .collect(),
            },
            StoredModListState {
                account_hex: "bb".repeat(32),
                seq: 1,
                targets: (0..4096u32)
                    .map(|i| ("pdq".to_string(), format!("{:064x}", i + 10_000)))
                    .collect(),
            },
            StoredModListState {
                account_hex: "cc".repeat(32),
                seq: 1,
                targets: vec![
                    ("pdq".to_string(), "11".repeat(32)),
                    ("post".to_string(), "22".repeat(32)),
                    ("account".to_string(), "33".repeat(32)),
                ],
            },
        ];
        moderation::enforce_mod_list_states_budget(&mut states);
        let total: usize = states.iter().map(|s| s.targets.len()).sum();
        assert!(total <= MAX_STORED_MOD_LIST_TARGETS_TOTAL);
        assert_eq!(states[2].targets.len(), 3);
        assert_eq!(states[2].targets[0].0, "account");
        assert_eq!(states[2].targets[1].0, "post");
        assert_eq!(states[2].targets[2].0, "pdq");
    }

    // キュレーターが PDQ ハッシュを削除して再公開すると、再同期で購読側からも消える。
    moderation::mod_list_update_core(
        &curator.state,
        Vec::new(),
        vec![kamelio_core::objects::ModTarget::pdq(pdq_a)],
    )
    .unwrap();
    let synced2 = moderation::sync_subscribed_mod_lists(&viewer.state).unwrap();
    assert!(synced2);
    let hashes2 = moderation::list_blocked_pdq_hashes_core(&viewer.state);
    assert_eq!(hashes2, vec![pdq_b_hex]);

    // 画像自動モデレーションのポリシー設定が CBOR 往復で保持される(既定はオフ)。
    let mut d = AppData::new();
    assert!(!d.mod_image_safety_enabled);
    assert!(d.mod_pdq_enabled);
    assert_eq!(d.mod_pdq_threshold, 31);
    d.mod_image_safety_enabled = true;
    d.mod_pdq_enabled = true;
    d.mod_pdq_threshold = 24;
    let raw = app_data_to_cbor(&d);
    let decoded = app_data_from_cbor(&raw);
    assert!(decoded.mod_image_safety_enabled);
    assert!(decoded.mod_pdq_enabled);
    assert_eq!(decoded.mod_pdq_threshold, 24);
}

/// フォロー中タイムラインの継続同期: 初回の取り込み後も、著者の新しい投稿が
/// 複数ラウンドにわたって届き続ける。マルチデバイス著者(リンクした第 2 端末からの
/// 投稿)も届く。
#[test]
fn e2e_following_timeline_continues_across_rounds() {
    let node = start_node();
    let a = device("ca", &node);
    let b = device("cb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&b.state, &a_hex).unwrap();

    // ラウンド 1: 最初の投稿が届く。
    social::publish_post_core(&a.state, "1 つめ", Vec::new()).unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(tl.iter().any(|p| p.body == "1 つめ"), "初回: {:?}", tl.iter().map(|p| p.body.as_str()).collect::<Vec<_>>());

    // ラウンド 2: 追加の投稿が届く(継続)。
    social::publish_post_core(&a.state, "2 つめ", Vec::new()).unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(tl.iter().any(|p| p.body == "2 つめ"), "2 回目: {:?}", tl.iter().map(|p| p.body.as_str()).collect::<Vec<_>>());

    // ラウンド 3: 空の同期(新着なし)を挟んでも次が届く。
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(tl.iter().any(|p| p.body == "2 つめ"));
    social::publish_post_core(&a.state, "3 つめ", Vec::new()).unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(tl.iter().any(|p| p.body == "3 つめ"), "3 回目: {:?}", tl.iter().map(|p| p.body.as_str()).collect::<Vec<_>>());

    // マルチデバイス: 著者が第 2 端末をリンクしてそこから投稿しても届く。
    let a2 = device("ca2", &node);
    link_device_account(&a, &a2);
    social::publish_post_core(&a2.state, "第 2 端末から", Vec::new()).unwrap();
    // 端末リストのキャッシュ(30 秒)を無効化するためキャッシュをクリアする。
    a2.state.device_list_cache.lock().unwrap().clear();
    b.state.device_list_cache.lock().unwrap().clear();
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(
        tl.iter().any(|p| p.body == "第 2 端末から"),
        "マルチデバイス: {:?}",
        tl.iter().map(|p| p.body.as_str()).collect::<Vec<_>>()
    );
}

/// 自分のプロフィールはローカルのタイムラインキャッシュから押し出された古い投稿も
/// ノードから取得して表示する(古い投稿がプロフィールから消える不具合の回帰テスト)。
#[test]
fn e2e_my_posts_recovers_old_posts_missing_from_local_timeline() {
    let node = start_node();
    let a = device("pa", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let old = social::publish_post_core(&a.state, "古い投稿", Vec::new()).unwrap();
    let old_key = social::cached_key(&old);
    social::publish_post_core(&a.state, "新しい投稿", Vec::new()).unwrap();

    // ローカルのタイムラインキャッシュから古い自分の投稿が押し出された状態を再現する。
    a.state
        .app_data
        .lock()
        .unwrap()
        .timeline
        .retain(|p| p.author_hex != a_hex || p.body == "新しい投稿");
    assert!(!a
        .state
        .app_data
        .lock()
        .unwrap()
        .timeline
        .iter()
        .any(|p| p.body == "古い投稿"));

    // 手元だけの即時表示でも、残っている新しい投稿は返る。
    let cached = social::cached_my_posts_core(&a.state).unwrap();
    assert!(cached.iter().any(|p| p.body == "新しい投稿"));
    assert!(!cached.iter().any(|p| p.body == "古い投稿"));

    let posts = social::my_posts_core(&a.state).unwrap();
    assert!(
        posts.iter().any(|p| p.key == old_key && p.body == "古い投稿"),
        "古い投稿がノードから取得される: {:?}",
        posts.iter().map(|p| p.body.as_str()).collect::<Vec<_>>()
    );
    assert!(posts.iter().any(|p| p.body == "新しい投稿"));
}

#[test]
fn e2e_my_posts_cache_refetches_when_local_post_disappears() {
    let node = start_node();
    let a = device("pc", &node);
    let a_hex = create_account(&a, &node, "Carol");
    let post = social::publish_post_core(&a.state, "手元の投稿", Vec::new()).unwrap();
    let key = social::cached_key(&post);

    // 1 回目: 手元にある投稿はネットワーク取得から外れ、キャッシュに手元のキーが残る。
    let first = social::my_posts_core(&a.state).unwrap();
    assert!(first.iter().any(|p| p.key == key));

    // 手元のどこからも消えたら、不完全なキャッシュを返さずノードから取り直す。
    {
        let mut d = a.state.app_data.lock().unwrap();
        d.timeline.retain(|p| p.author_hex != a_hex);
        d.inbound.retain(|p| p.author_hex != a_hex);
    }
    if let Ok(mut f) = a.state.foreign_posts.lock() {
        f.retain(|p| p.author_hex != a_hex);
    }
    let again = social::my_posts_core(&a.state).unwrap();
    assert!(
        again.iter().any(|p| p.key == key && p.body == "手元の投稿"),
        "手元から消えた投稿がキャッシュ無効化で取り直される: {:?}",
        again.iter().map(|p| p.body.as_str()).collect::<Vec<_>>()
    );
}

/// ユーザーページは最新のキーが反応だけの投稿(いいね・取り消しなど)でも、
/// その下にある通常の投稿を表示する(反応だけを数えて打ち切らない)。
#[test]
fn e2e_user_page_skips_reaction_posts_when_listing() {
    let node = start_node();
    let a = device("up-a", &node);
    let b = device("up-b", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    let post = social::publish_post_core(&a.state, "プロフィールに見える投稿", Vec::new()).unwrap();
    let post_key = social::cached_key(&post);
    // A の最新キーを反応だけの投稿で埋める(旧実装は最新 20 件を反応だけで数え、
    // 投稿を取らないまま打ち切っていた)。自分の投稿への反応にして通知の送信を避ける。
    for i in 0..21 {
        let action = if i % 2 == 0 { "like" } else { "unlike" };
        social::react_post_core(&a.state, post_key.clone(), action.into()).unwrap();
    }
    let view = social::fetch_user_core(&b.state, a_hex.clone()).unwrap();
    assert!(
        view.posts
            .iter()
            .any(|p| p.key == post_key && p.body == "プロフィールに見える投稿"),
        "反応だけの投稿が最新でも通常の投稿が見える: {:?}",
        view.posts.iter().map(|p| p.body.as_str()).collect::<Vec<_>>()
    );
}

/// ユーザーページで確かめた著者の削除は記録され、キャッシュ済みの元の投稿も
/// 個別取得で表示されない。
#[test]
fn e2e_user_page_records_deletion_for_cached_posts() {
    let node = start_node();
    let a = device("ud-a", &node);
    let b = device("ud-b", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    let post = social::publish_post_core(&a.state, "あとで消す投稿", Vec::new()).unwrap();
    let key = social::cached_key(&post);
    let before = social::fetch_user_core(&b.state, a_hex.clone()).unwrap();
    assert!(before.posts.iter().any(|p| p.key == key));
    // Bob のキャッシュに元の投稿がある状態で Alice が削除する。
    extras::delete_post_core(&a.state, key.clone()).unwrap();
    let after = social::fetch_user_core(&b.state, a_hex.clone()).unwrap();
    assert!(!after.posts.iter().any(|p| p.key == key));
    assert!(
        social::get_post_core(&b.state, key.clone()).unwrap().is_none(),
        "キャッシュ済みでも削除を記録して出さない"
    );
}

/// 削除された投稿は、いいね一覧・ブックマーク一覧にも表示しない。
#[test]
fn e2e_deleted_post_hidden_from_likes_and_bookmarks() {
    let node = start_node();
    let a = device("lb-a", &node);
    let b = device("lb-b", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&b.state, &a_hex).unwrap();
    let post = social::publish_post_core(&a.state, "いいねとブックマークの対象", Vec::new()).unwrap();
    let key = social::cached_key(&post);
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(tl.iter().any(|p| p.key == key));
    social::react_post_core(&b.state, key.clone(), "like".into()).unwrap();
    assert!(social::toggle_bookmark_core(&b.state, key.clone()).unwrap());
    assert!(social::liked_posts_core(&b.state)
        .unwrap()
        .iter()
        .any(|p| p.key == key));
    assert!(social::list_bookmarks_core(&b.state)
        .unwrap()
        .iter()
        .any(|p| p.key == key));
    // Alice が削除し、Bob が同期で受け取る。
    extras::delete_post_core(&a.state, key.clone()).unwrap();
    let _ = fetch_timeline_core(&b.state).unwrap();
    assert!(
        social::liked_posts_core(&b.state).unwrap().is_empty(),
        "削除された投稿はいいね一覧に出さない"
    );
    assert!(
        social::list_bookmarks_core(&b.state).unwrap().is_empty(),
        "削除された投稿はブックマーク一覧に出さない"
    );
}

/// 著者が投稿を消してから新しく投稿しても、フォロワーのタイムラインは進み続ける。
/// 削除の印は恒久な欠落で配布途中ではない — 新しい投稿でリベースを待つと、
/// 削除のたびに取り込みが止まりタイムラインが更新されなくなる(実ノードで再現した不具合)。
#[test]
fn e2e_following_timeline_continues_after_author_deletes_posts() {
    let node = start_node();
    let a = device("da", &node);
    let b = device("db", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&b.state, &a_hex).unwrap();

    // 3 件投稿してフォロワーに全部届ける。
    social::publish_post_core(&a.state, "1 件め", Vec::new()).unwrap();
    social::publish_post_core(&a.state, "消す投稿", Vec::new()).unwrap();
    social::publish_post_core(&a.state, "3 件め", Vec::new()).unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(tl.iter().any(|p| p.body == "消す投稿"));

    // 著者が真ん中の投稿を消す(ノードには削除の印が残り、連鎖に永久の欠落ができる)。
    let key = social::timeline_view(&a.state, &a_hex)
        .unwrap()
        .iter()
        .find(|p| p.body == "消す投稿")
        .map(|p| p.key.clone())
        .expect("消す投稿のキー");
    extras::delete_post_core(&a.state, key).unwrap();

    // 削除の直後に新しい投稿(鮮度は高い — 待機の対象になりうる)。
    social::publish_post_core(&a.state, "削除のあとの投稿", Vec::new()).unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(
        tl.iter().any(|p| p.body == "削除のあとの投稿"),
        "削除をまたいで新着が届く: {:?}",
        tl.iter().map(|p| p.body.as_str()).collect::<Vec<_>>()
    );
    // 削除された投稿はフォロワー側でも消える(著者の後続投稿が運ぶ削除参照で)。
    assert!(
        !tl.iter().any(|p| p.body == "消す投稿"),
        "削除はフォロワーにも伝わる"
    );

    // さらに次のラウンドでも新着が届く(停滞していない)。
    social::publish_post_core(&a.state, "さらに次", Vec::new()).unwrap();
    let tl = fetch_timeline_core(&b.state).unwrap();
    assert!(
        tl.iter().any(|p| p.body == "さらに次"),
        "停滞していない: {:?}",
        tl.iter().map(|p| p.body.as_str()).collect::<Vec<_>>()
    );
}

/// 悪意あるノード(または鍵の先取り)が本物の投稿の位置に偽の削除の印を置いても、
/// 正直なノードに残る本物が勝って検閲にならないことのリグレッション。
#[test]
fn e2e_forged_tombstone_does_not_censor_genuine_posts() {
    let (node1, node1_handle) = start_node_with_handle();
    let node2 = start_node();
    // Alice は node2(正直)だけに投稿を配る。Bob は node1(占拠された)を先に当たる。
    let a = device("da", &node2);
    let b = device("db", &node1);
    let a_hex = create_account(&a, &node2, "Alice");
    let _b_hex = create_account(&b, &node1, "Bob");
    with_app_data(&b.state, |d| {
        d.nodes.push(node2.clone());
    })
    .unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();

    // 攻撃者が node1 の投稿キー位置を偽の印で先に占拠する(版は 1 — 本物の投稿も
    // 版 1 で不変なので、先に置かれると版の床で本物が拒否される位置取り)。
    // 現在のノードは版 1 の印を拒否する(node.rs の単体テスト)が、更新前のノードは
    // 受け付けていたため、旧ノードを直接模擬してクライアント側の耐性を確かめる。
    let (acc, dev_id) = with_client(&a.state, |c| {
        Ok((c.account().account_id(), c.account().device().device_id()))
    })
    .unwrap();
    let expires = now() + 30 * 24 * 3600;
    {
        let mut n = node1_handle.lock().unwrap();
        for pos in 0u64..8 {
            let key = kamelio_client::social::post_key(&acc, &dev_id, pos);
            n.objects
                .put(
                    kamelio_net::protocol::objkind::POST,
                    &key,
                    1,
                    extras::DELETED_MARKER.to_vec(),
                    expires,
                    now(),
                )
                .unwrap();
        }
    }

    // Alice の投稿は node2 にだけ載る(node1 は占拠で本物を置けない)。
    social::publish_post_core(&a.state, "検閲されない投稿 1", Vec::new()).unwrap();
    social::publish_post_core(&a.state, "検閲されない投稿 2", Vec::new()).unwrap();

    // Bob は node1 を先に当たるが、node2 の本物が偽の印に勝って届く。
    let tl = fetch_timeline_core(&b.state).unwrap();
    for body in ["検閲されない投稿 1", "検閲されない投稿 2"] {
        assert!(
            tl.iter().any(|p| p.body == body),
            "{body} が偽の印に隠されない: {:?}",
            tl.iter().map(|p| p.body.as_str()).collect::<Vec<_>>()
        );
    }
}

/// 端末リンクで DM 履歴(700 KiB 超の複数チャンク分割)・既読位置・グループ履歴・
/// 連絡先・設定・自分の ModList(PDQ 含む)・購読中 ModList が丸ごと同期されること。
#[test]
fn e2e_device_link_transfers_full_dm_history_settings_and_modlists_chunked() {
    let node = start_node();
    let a = device("fullsync-a", &node);
    let j = device("fullsync-j", &node);
    let _a_hex = create_account(&a, &node, "FullSyncA");

    let peer_hex = "11".repeat(32);
    let curator_hex = "22".repeat(32);
    let own_pdq = [0xab_u8; 32];
    let sub_pdq = [0xcd_u8; 32];
    let own_pdq_hex = hex_encode(&own_pdq);
    let sub_pdq_hex = hex_encode(&sub_pdq);

    // 自分の ModList に PDQ ハッシュを追加・公開。
    moderation::mod_list_update_core(
        &a.state,
        vec![kamelio_core::objects::ModTarget::pdq(own_pdq)],
        Vec::new(),
    )
    .unwrap();

    // 700 KiB を超える DM 履歴・既読・グループ履歴・連絡先・設定・購読 ModList をセット。
    {
        let mut d = a.state.app_data.lock().unwrap();
        d.contacts.push(Contact {
            account_hex: peer_hex.clone(),
            display_name: "Peer".into(),
            devices: Vec::new(),
            bio: "hello".into(),
            avatar: String::new(),
            follow: true,
            verified_fp: String::new(),
            profile_version: 0,
        });
        let chunk_text = "x".repeat(2048);
        for i in 0..420u64 {
            d.messages.push(StoredMessage {
                id: format!("m-{i}"),
                peer_hex: peer_hex.clone(),
                from_me: i % 2 == 0,
                body: format!("msg-{i}:{chunk_text}"),
                at: 2000 + i,
                atts: Vec::new(),
                unsent: false,
            });
        }
        d.dm_read.push((peer_hex.clone(), 2400));
        d.dm_opened.push((peer_hex.clone(), 2419));
        d.group_messages.push(StoredGroupMessage {
            id: "gm-1".into(),
            group_hex: "33".repeat(32),
            sender_hex: peer_hex.clone(),
            body: "group history".into(),
            at: 3000,
            mid: None,
            reply: None,
        });
        d.group_read.push(("33".repeat(32), vec![(peer_hex.clone(), 3000)]));
        d.group_opened.push(("33".repeat(32), 3001));
        d.mod_list_subscriptions.push(curator_hex.clone());
        d.mod_list_states.push(StoredModListState {
            account_hex: curator_hex.clone(),
            seq: 5,
            targets: vec![("pdq".into(), sub_pdq_hex.clone())],
        });
        d.mod_image_safety_enabled = true;
        d.mod_pdq_enabled = true;
        d.mod_pdq_threshold = 24;
        d.muted_words.push("spoiler".into());
    }

    // 端末リンクを実行(送信側が 2 チャンク以上に分割して配送し、受信側が再結合する)。
    let code = devices::link_join_start_core(&j.state).unwrap();
    devices::link_accept_start_core(&a.state, code).unwrap();
    let mut verified = false;
    for _ in 0..20 {
        let js = devices::link_join_poll_core(&j.state).unwrap();
        let as_ = devices::link_accept_poll_core(&a.state).unwrap();
        if js.phase == "verify" && as_.phase == "verify" {
            verified = true;
            break;
        }
    }
    assert!(verified, "リンクがコード照合まで進む");

    devices::link_accept_confirm_core(&a.state).unwrap();
    let mut ready = false;
    for _ in 0..20 {
        let js = devices::link_join_poll_core(&j.state).unwrap();
        if js.phase == "ready" {
            ready = true;
            break;
        }
    }
    assert!(ready, "複数チャンクの転送がすべて届き ready になる");

    devices::link_join_finish_core(&j.state, "link-pass-1234".into()).unwrap();

    // 受信側で全データが復元されていることを検証。
    {
        let d = j.state.app_data.lock().unwrap();
        assert_eq!(d.messages.len(), 420);
        assert!(d.messages[0].body.starts_with("msg-0:"));
        assert!(d.messages[419].body.starts_with("msg-419:"));
        assert_eq!(d.dm_read, vec![(peer_hex.clone(), 2400)]);
        assert_eq!(d.dm_opened, vec![(peer_hex.clone(), 2419)]);
        assert_eq!(d.group_messages.len(), 1);
        assert_eq!(d.group_messages[0].body, "group history");
        assert_eq!(d.group_opened, vec![("33".repeat(32), 3001)]);
        assert_eq!(d.contacts.len(), 1);
        assert_eq!(d.contacts[0].account_hex, peer_hex);
        assert_eq!(d.mod_list_subscriptions, vec![curator_hex]);
        assert!(d.mod_image_safety_enabled);
        assert!(d.mod_pdq_enabled);
        assert_eq!(d.mod_pdq_threshold, 24);
        assert_eq!(d.muted_words, vec!["spoiler".to_string()]);
    }
    // 自分の ModList と購読中 ModList の両方の PDQ ハッシュが即座に有効。
    let pdqs = moderation::list_blocked_pdq_hashes_core(&j.state);
    assert_eq!(pdqs, vec![own_pdq_hex, sub_pdq_hex]);
}

/// スレッドミュート・画像 Alt テキスト・消えるメッセージ(DM/グループ)のロジックと永続化。
#[test]
fn thread_mute_alt_text_and_disappearing_messages_roundtrip() {
    let peer = "aa".repeat(32);
    let group = "bb".repeat(32);
    let root_key = format!("{}.{}.0.{}", "cc".repeat(32), "dd".repeat(16), "ee".repeat(32));

    let mut d = AppData::new();
    d.muted_threads.push(root_key.clone());
    d.dm_disappear_secs.push((peer.clone(), 86_400, 500));
    d.group_disappear_secs.push((group.clone(), 604_800, 500));
    d.messages.push(StoredMessage {
        id: "old".into(),
        peer_hex: peer.clone(),
        from_me: false,
        body: "expired".into(),
        at: 1_000,
        atts: Vec::new(),
        unsent: false,
    });
    d.messages.push(StoredMessage {
        id: "fresh".into(),
        peer_hex: peer.clone(),
        from_me: true,
        body: "keep".into(),
        at: 700_000,
        atts: Vec::new(),
        unsent: false,
    });
    d.group_messages.push(StoredGroupMessage {
        id: "g-old".into(),
        group_hex: group.clone(),
        sender_hex: peer.clone(),
        body: "expired-g".into(),
        at: 1_000,
        mid: None,
        reply: None,
    });
    d.group_messages.push(StoredGroupMessage {
        id: "g-fresh".into(),
        group_hex: group.clone(),
        sender_hex: peer.clone(),
        body: "keep-g".into(),
        at: 700_000,
        mid: None,
        reply: None,
    });

    // CBOR 往復でスレッドミュートと消えるメッセージ設定が保持される。
    let raw = app_data_to_cbor(&d);
    let mut back = app_data_from_cbor(&raw);
    assert_eq!(back.muted_threads, vec![root_key.clone()]);
    assert_eq!(back.dm_disappear_secs, vec![(peer.clone(), 86_400, 500)]);
    assert_eq!(back.group_disappear_secs, vec![(group.clone(), 604_800, 500)]);

    // 期限切れメッセージのみ自動消去される。
    assert!(extras::purge_expired_messages(&mut back, 700_100));
    assert_eq!(back.messages.len(), 1);
    assert_eq!(back.messages[0].id, "fresh");
    assert_eq!(back.group_messages.len(), 1);
    assert_eq!(back.group_messages[0].id, "g-fresh");

    // スレッドミュートはルート投稿とその返信の両方を隠す。
    let reply_post = CachedPost {
        id: "ff".repeat(32),
        author_hex: "cc".repeat(32),
        device_hex: "dd".repeat(16),
        body: "reply".into(),
        at: 100,
        created_at: 100,
        key_seq: 1,
        device_sequence: 1,
        refs: vec![format!("{}{}", social::REF_REPLY, root_key)],
        cw: None,
        poll: None,
        poll_known: false,
    };
    assert!(extras::is_muted(&back, &reply_post, &"00".repeat(32)));

    // 画像 Alt テキストの抽出(alt:<idx>:<text>)。
    let refs = vec![
        "att:km1|image/png|10|1|a|b|c".to_string(),
        "att:km1|image/png|10|1|d|e|f".to_string(),
        "alt:1:夕焼けの海".to_string(),
    ];
    assert_eq!(
        social::alts_of(&refs, 2),
        vec![String::new(), "夕焼けの海".to_string()]
    );
}

// 消えるメッセージのタイマーは DM のメタ情報で相手に伝わり、双方向に同じ
// タイマーで消える。競合は設定時刻の新しい方が勝ち、オフも伝わる。
#[test]
fn e2e_dm_disappearing_timer_syncs_to_peer() {
    let node = start_node();
    let a = device("dpa", &node);
    let b = device("dpb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&a.state, &b_hex).unwrap();
    add_contact_core(&b.state, &a_hex).unwrap();

    // A が 24 時間に設定すると、本文のやり取りが無くても制御メッセージで B に伝わる。
    extras::set_dm_disappear_core(&a.state, &b_hex, 86_400).unwrap();
    poll_messages_core(&b.state).unwrap();
    let rule = b
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == a_hex)
        .cloned();
    assert_eq!(
        rule.map(|(_, t, _)| t),
        Some(86_400),
        "相手の設定が制御メッセージで採用される"
    );
    // 相手が値を変えたので通知が出る(気付かずに履歴の消え方が変わらないように)。
    assert!(
        b.state
            .app_data
            .lock()
            .unwrap()
            .notifications
            .iter()
            .any(|n| n.kind == "dm_disappear" && n.actor_hex == a_hex && n.text == "86400"),
        "タイマーの設定は通知される"
    );

    // タイマー設定より前のメッセージは設定直後に遡って消えず、設定時点から
    // 指定時間が過ぎてから消える(設定後のメッセージは送信時刻から数える)。
    let set_at_b = b
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == a_hex)
        .map(|(_, _, s)| *s)
        .unwrap();
    let old_at = now().saturating_sub(90_000);
    with_app_data(&b.state, |d| {
        d.messages.push(StoredMessage {
            id: "oldmsg".into(),
            peer_hex: a_hex.clone(),
            from_me: false,
            body: "not yet expired".into(),
            at: old_at,
            atts: Vec::new(),
            unsent: false,
        });
    })
    .unwrap();
    let purged_early = with_app_data(&b.state, |d| extras::purge_expired_messages(d, set_at_b + 10)).unwrap();
    assert!(!purged_early, "設定直後は過去のメッセージも残る");
    assert!(
        messages(&b).iter().any(|m| m.id == "oldmsg"),
        "設定から指定時間が過ぎるまでは過去のメッセージが残る"
    );
    let purged = with_app_data(&b.state, |d| extras::purge_expired_messages(d, set_at_b + 86_400)).unwrap();
    assert!(purged);
    assert!(
        !messages(&b).iter().any(|m| m.id == "oldmsg"),
        "設定から指定時間が過ぎたメッセージは消える"
    );

    // 本文つきの DM でもヒントは届く — B 側の項目を消しても、制御メッセージを
    // 新たに送らず通常の DM だけで再び採用される(経路の独立性)。
    with_app_data(&b.state, |d| {
        d.dm_disappear_secs.retain(|(p, ..)| *p != a_hex);
    })
    .unwrap();
    send_dm_core(&a.state, b_hex.clone(), "hello".into(), None).unwrap();
    poll_messages_core(&b.state).unwrap();
    assert!(messages(&b).iter().any(|m| m.body == "hello"));
    let rule = b
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == a_hex)
        .cloned();
    assert_eq!(
        rule.map(|(_, t, _)| t),
        Some(86_400),
        "通常の DM に乗ったヒントでも再採用される"
    );

    // A がオフに戻すと、オフも伝わる(項目は残り秒が 0 になる)。
    std::thread::sleep(std::time::Duration::from_millis(1100));
    extras::set_dm_disappear_core(&a.state, &b_hex, 0).unwrap();
    poll_messages_core(&b.state).unwrap();
    let rule = b
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == a_hex)
        .cloned();
    assert_eq!(rule.map(|(_, t, _)| t), Some(0), "オフも同期される");
    // オフへの変更も通知される(内容は更新されて 1 件のまま)。
    let notes: Vec<_> = b
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .filter(|n| n.kind == "dm_disappear" && n.actor_hex == a_hex)
        .map(|n| n.text.clone())
        .collect();
    assert_eq!(notes, vec!["0".to_string()], "オフも通知に反映される");
}

/// 返したことのない相手(端末リストで解決済みの stranger)のヒントは採用しない —
/// 乗っていない会話の履歴を、一方的な送信者に消させない(証拠の自動消去を防ぐ)。
/// 返信すれば双方向の会話として採用される。
#[test]
fn e2e_dm_disappear_hint_ignored_for_unilateral_stranger() {
    let node = start_node();
    let a = device("uha", &node);
    let b = device("uhb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&a.state, &b_hex).unwrap();
    // A(連絡先でない相手)から B へ — B は返さない。端末リスト検証で解決済みにはなる。
    send_dm_core(&a.state, b_hex.clone(), "やあ".into(), None).unwrap();
    poll_messages_core(&b.state).unwrap();
    assert!(b
        .state
        .app_data
        .lock()
        .unwrap()
        .sender_map
        .iter()
        .any(|x| x.account_hex == a_hex));

    // A が 24 時間に設定 — 制御メッセージは届くが、返していない相手のヒントは採用しない。
    extras::set_dm_disappear_core(&a.state, &b_hex, 86_400).unwrap();
    poll_messages_core(&b.state).unwrap();
    assert!(
        !b.state
            .app_data
            .lock()
            .unwrap()
            .dm_disappear_secs
            .iter()
            .any(|(p, ..)| *p == a_hex),
        "返していない相手のヒントは採用しない"
    );

    // B が返信すると双方向の会話になる — 以後のヒントは採用される。
    send_dm_core(&b.state, a_hex.clone(), "はじめまして".into(), None).unwrap();
    send_dm_core(&a.state, b_hex.clone(), "どうも".into(), None).unwrap();
    poll_messages_core(&b.state).unwrap();
    let rule = b
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == a_hex)
        .cloned();
    assert_eq!(
        rule.map(|(_, t, _)| t),
        Some(86_400),
        "返信後は双方向の会話として採用される"
    );
}

/// 連絡先の端末一覧にまだ載っていない新しい端末からでも、解決先が連絡先の
/// アカウントなら採用する(連絡先の新端末は連絡先と同じ信頼)。
#[test]
fn e2e_dm_disappear_hint_adopted_for_contacts_new_device() {
    let node = start_node();
    let a = device("cna", &node);
    let b = device("cnb", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&a.state, &b_hex).unwrap();
    send_dm_core(&a.state, b_hex.clone(), "やあ".into(), None).unwrap();
    poll_messages_core(&b.state).unwrap();
    // B は A を連絡先に足したが、端末一覧が古く A の端末を含まない状態を再現する
    // (連絡先を足した後で相手が端末を増やした場合に相当)。
    add_contact_core(&b.state, &a_hex).unwrap();
    with_app_data(&b.state, |d| {
        if let Some(c) = d.contacts.iter_mut().find(|c| c.account_hex == a_hex) {
            c.devices.clear();
        }
    })
    .unwrap();
    assert!(b
        .state
        .app_data
        .lock()
        .unwrap()
        .sender_map
        .iter()
        .any(|x| x.account_hex == a_hex));

    // 返していなくても、解決先が連絡先なら採用される。
    extras::set_dm_disappear_core(&a.state, &b_hex, 86_400).unwrap();
    poll_messages_core(&b.state).unwrap();
    let rule = b
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == a_hex)
        .cloned();
    assert_eq!(
        rule.map(|(_, t, _)| t),
        Some(86_400),
        "連絡先の新しい端末からのヒントは採用される"
    );
}

// 消えるメッセージの本文が消えるとき、通知に残った抜粋(先頭 40 文字)も
// 同じ期限で消える — 残っていると消去の保証が破れる。
#[test]
fn dm_disappear_purge_covers_notification_snippets() {
    let peer = "aa".repeat(32);
    let now_ts = 1_000_000u64;
    let mut d = AppData::new();
    d.dm_disappear_secs.push((peer.clone(), 86_400, 100));
    // 期限切れのメッセージと、その抜粋を持つ通知。
    let old_at = now_ts - 90_000;
    d.messages.push(StoredMessage {
        id: "m1".into(),
        peer_hex: peer.clone(),
        from_me: false,
        body: "secret body".into(),
        at: old_at,
        atts: Vec::new(),
        unsent: false,
    });
    d.notifications.push(Notif {
        id: format!("dm:{peer}"),
        kind: "dm".into(),
        actor_hex: peer.clone(),
        post_key: String::new(),
        text: "secret body".into(),
        at: old_at,
        event_at: 0,
    });
    // 期限内の新しいメッセージと通知は残る。
    d.messages.push(StoredMessage {
        id: "m2".into(),
        peer_hex: peer.clone(),
        from_me: false,
        body: "fresh".into(),
        at: now_ts - 100,
        atts: Vec::new(),
        unsent: false,
    });
    assert!(extras::purge_expired_messages(&mut d, now_ts));
    assert!(!d.messages.iter().any(|m| m.id == "m1"), "期限切れは消える");
    assert!(d.messages.iter().any(|m| m.id == "m2"), "期限内は残る");
    assert!(
        d.notifications.is_empty(),
        "期限切れの発言の通知は残らない(抜粋が消去の保証を破らない)"
    );
    // 通知が新しければ(最新発言が期限内なら)残る。
    d.notifications.push(Notif {
        id: format!("dm:{peer}"),
        kind: "dm".into(),
        actor_hex: peer.clone(),
        post_key: String::new(),
        text: "fresh".into(),
        at: now_ts - 100,
        event_at: 0,
    });
    assert!(!extras::purge_expired_messages(&mut d, now_ts));
    assert_eq!(d.notifications.len(), 1, "期限内の通知は残る");
}

// 設定時刻は必ず現在の項目より進む — 端末の時計が逆行しても、明示した変更が
// タイムスタンプ比較で負けて相手に伝わらない事態を防ぐ。
#[test]
fn dm_disappear_set_at_is_monotonic() {
    let node = start_node();
    let a = device("dpmon", &node);
    let a_hex = create_account(&a, &node, "Mono");
    let peer = "cd".repeat(32);
    // 未来の設定時刻を持つ項目を直接仕込む(時計が進みすぎていた過去の変更に相当)。
    let future = now() + 10_000;
    with_app_data(&a.state, |d| {
        d.dm_disappear_secs.push((peer.clone(), 86_400, future));
    })
    .unwrap();
    // 時計が逆行した状況を模す — 実時間の now は項目の時刻より小さい。
    extras::set_dm_disappear_core(&a.state, &peer, 0).ok();
    let rule = a
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == peer)
        .cloned();
    assert_eq!(
        rule.map(|(_, t, s)| (t, s)),
        Some((0, future + 1)),
        "新しい変更は既存の時刻+1で勝つ(時計の逆行に負けない)"
    );
    let _ = a_hex;
}

// 設定変更の制御メッセージは自分の別端末にも写しが届く — 相手の活動(エコー)や
// 本文の DM を待たずに、自分の端末間だけでタイマーが収束する。
#[test]
fn e2e_dm_disappearing_timer_syncs_to_own_devices() {
    let node = start_node();
    let a = device("dpowna", &node);
    let j = device("dpownj", &node);
    let b = device("dpownb", &node);
    let _a_hex = create_account(&a, &node, "AliceOwn");
    let b_hex = create_account(&b, &node, "BobOwn");
    link_device_account(&a, &j);
    add_contact_core(&a.state, &b_hex).unwrap();

    // A がタイマーを変えると、J には B とのやり取りが一切無くても
    // (連絡先にも載っていなくても)写しで設定が届く。
    extras::set_dm_disappear_core(&a.state, &b_hex, 86_400).unwrap();
    poll_messages_core(&j.state).unwrap();
    let rule = j
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == b_hex)
        .cloned();
    assert_eq!(
        rule.map(|(_, t, _)| t),
        Some(86_400),
        "自分の別端末にも制御メッセージの写しで収束する"
    );

    // オフへの変更も写しで伝わる。
    std::thread::sleep(std::time::Duration::from_millis(1100));
    extras::set_dm_disappear_core(&a.state, &b_hex, 0).unwrap();
    poll_messages_core(&j.state).unwrap();
    let rule = j
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == b_hex)
        .cloned();
    assert_eq!(rule.map(|(_, t, _)| t), Some(0), "オフも自分の端末に同期される");

    // 相手が見つからない(ネットワークにいない)相手への設定でも、自分の端末間は
    // 収束する — 自分の端末の収束を相手の到達可能性に依存させない。
    let ghost = "ef".repeat(32);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    extras::set_dm_disappear_core(&a.state, &ghost, 86_400).ok();
    poll_messages_core(&j.state).unwrap();
    let rule = j
        .state
        .app_data
        .lock()
        .unwrap()
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == ghost)
        .cloned();
    assert_eq!(
        rule.map(|(_, t, _)| t),
        Some(86_400),
        "相手が到達不能でも自分の端末には写しが届く"
    );
}

// タイマーの採用ルール: 新しい設定だけが勝ち、遠未来の設定時刻は頭打ち、
// 不正な秒数は捨てる。
#[test]
fn dm_disappear_hint_adoption_rules() {
    let peer = "aa".repeat(32);
    let now_ts = 1_000_000u64;
    let mut d = AppData::new();

    // 未設定なら採用する。
    assert!(extras::adopt_dm_disappear_hint(&mut d, &peer, 86_400, 100, now_ts));
    assert_eq!(
        d.dm_disappear_secs,
        vec![(peer.clone(), 86_400, 100)]
    );

    // 古い・同じ設定時刻のヒントは採用しない。
    assert!(!extras::adopt_dm_disappear_hint(&mut d, &peer, 604_800, 99, now_ts));
    assert!(!extras::adopt_dm_disappear_hint(&mut d, &peer, 604_800, 100, now_ts));
    assert_eq!(d.dm_disappear_secs, vec![(peer.clone(), 86_400, 100)]);

    // 同時刻のタイで同じ値なら変えない(揺れを防ぐ)。
    assert!(!extras::adopt_dm_disappear_hint(&mut d, &peer, 86_400, 100, now_ts));
    assert_eq!(d.dm_disappear_secs, vec![(peer.clone(), 86_400, 100)]);

    // 同時刻のタイは短い方に倒れて収束する(両側が同じ秒に変えても発散しない)。
    // まず新しい時刻で 604_800 にしてから、同じ時刻で短い 86_400 が採用される。
    assert!(extras::adopt_dm_disappear_hint(&mut d, &peer, 604_800, 150, now_ts));
    assert!(extras::adopt_dm_disappear_hint(&mut d, &peer, 86_400, 150, now_ts));
    assert_eq!(d.dm_disappear_secs, vec![(peer.clone(), 86_400, 150)]);
    // 逆方向(タイで長い方)は拒否される。
    assert!(!extras::adopt_dm_disappear_hint(&mut d, &peer, 604_800, 150, now_ts));
    assert_eq!(d.dm_disappear_secs, vec![(peer.clone(), 86_400, 150)]);
    // オフは無限大として比較する — タイではオン(消える方向)に負ける。
    assert!(extras::adopt_dm_disappear_hint(&mut d, &peer, 0, 180, now_ts));
    assert_eq!(d.dm_disappear_secs, vec![(peer.clone(), 0, 180)]);
    assert!(extras::adopt_dm_disappear_hint(&mut d, &peer, 604_800, 180, now_ts));
    assert_eq!(d.dm_disappear_secs, vec![(peer.clone(), 604_800, 180)]);
    // タイでオフへは倒れない。
    assert!(!extras::adopt_dm_disappear_hint(&mut d, &peer, 0, 180, now_ts));
    assert_eq!(d.dm_disappear_secs, vec![(peer.clone(), 604_800, 180)]);

    // 新しい設定時刻なら採用する(値はオフでも)。
    assert!(extras::adopt_dm_disappear_hint(&mut d, &peer, 0, 200, now_ts));
    assert_eq!(d.dm_disappear_secs, vec![(peer.clone(), 0, 200)]);

    // 許可されない秒数は捨てる。
    assert!(!extras::adopt_dm_disappear_hint(&mut d, &peer, 123, 300, now_ts));
    assert_eq!(d.dm_disappear_secs, vec![(peer.clone(), 0, 200)]);

    // 遠未来の設定時刻は受信時刻に頭打ちされる(pinning できない)。
    let mut d2 = AppData::new();
    assert!(extras::adopt_dm_disappear_hint(&mut d2, &peer, 86_400, u64::MAX, now_ts));
    assert_eq!(d2.dm_disappear_secs, vec![(peer.clone(), 86_400, now_ts)]);
    // 頭打ちされた時刻より今の設定が新しければ上書きできる。
    assert!(extras::adopt_dm_disappear_hint(&mut d2, &peer, 0, now_ts + 1, now_ts + 1));
    assert_eq!(d2.dm_disappear_secs, vec![(peer.clone(), 0, now_ts + 1)]);
}

// スレッドミュートは返信連鎖の祖先にまで遡って効く。直接の親だけでは
// 孫返信がタイムラインに素通りし、ミュートの意味が無い。
#[test]
fn thread_mute_covers_transitive_descendants() {
    let author = "cc".repeat(32);
    let device = "dd".repeat(16);
    let root_key = format!("{author}.{device}.0.{}", "ee".repeat(32));
    let reply_key = format!("{author}.{device}.1.{}", "ff".repeat(32));

    let post = |id: String, key_seq: u64, refs: Vec<String>| CachedPost {
        id,
        author_hex: author.clone(),
        device_hex: device.clone(),
        body: "x".into(),
        at: 100,
        created_at: 100,
        key_seq,
        device_sequence: key_seq,
        refs,
        cw: None,
        poll: None,
        poll_known: false,
    };

    let mut d = AppData::new();
    d.muted_threads.push(root_key.clone());
    // 親(返信)が corpus にいると、孫返信は祖先を遡ってミュートされる。
    d.timeline.push(post("ff".repeat(32), 1, vec![format!("{}{}", social::REF_REPLY, root_key)]));
    let grandchild = post("ab".repeat(32), 2, vec![format!("{}{}", social::REF_REPLY, reply_key)]);
    assert!(extras::is_thread_muted(&d, &grandchild));

    // 親が corpus に居なければ探索はそこで打ち切り(ベストエフォート)。
    // クラッシュ・無限ループせず false を返す。
    let mut d2 = AppData::new();
    d2.muted_threads.push(root_key.clone());
    assert!(!extras::is_thread_muted(&d2, &grandchild));

    // ミュートされていない祖先連鎖は false。
    let mut d3 = AppData::new();
    d3.muted_threads.push(format!("{author}.{device}.0.{}", "11".repeat(32)));
    d3.timeline.push(post("ff".repeat(32), 1, vec![format!("{}{}", social::REF_REPLY, root_key)]));
    assert!(!extras::is_thread_muted(&d3, &grandchild));

    // 循環した参照でも打ち切る(無限ループしない)。
    let mut d4 = AppData::new();
    let loop_a_key = format!("{author}.{device}.3.{}", "a1".repeat(32));
    let loop_b_key = format!("{author}.{device}.4.{}", "b2".repeat(32));
    d4.timeline.push(post("a1".repeat(32), 3, vec![format!("{}{}", social::REF_REPLY, loop_b_key)]));
    d4.timeline.push(post("b2".repeat(32), 4, vec![format!("{}{}", social::REF_REPLY, loop_a_key)]));
    d4.muted_threads.push(format!("{author}.{device}.9.{}", "99".repeat(32)));
    assert!(!extras::is_thread_muted(&d4, &post("c3".repeat(32), 5, vec![format!("{}{}", social::REF_REPLY, loop_a_key)])));

    // 連番の違うミラーでも同一性ベースでミュートに一致する。
    let mut d5 = AppData::new();
    let mirrored = format!("{author}.{device}.7.{}", "ee".repeat(32));
    d5.muted_threads.push(mirrored);
    assert!(extras::is_thread_muted(&d5, &post("ee".repeat(32), 0, Vec::new())));
}

/// いいね通知が Notice とタイムライン同期の両経路から二重に入らないこと。
#[test]
fn e2e_like_notification_not_duplicated_by_timeline_sync() {
    let node = start_node();
    let a = device("lka", &node);
    let b = device("lkb", &node);
    let _a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    // Alice が Bob をフォローしているので、Bob の反応投稿はタイムライン同期でも届く。
    add_contact_core(&a.state, &b_hex).unwrap();
    let post = social::publish_post_core(&a.state, "like target", Vec::new()).unwrap();
    let key = social::cached_key(&post);
    social::react_post_core(&b.state, key, "like".into()).unwrap();
    let _ = poll_messages_core(&a.state);
    let after_poll: Vec<String> = a
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .filter(|n| n.kind == "like")
        .map(|n| n.id.clone())
        .collect();
    assert_eq!(after_poll.len(), 1, "Notice 経路で 1 件: {after_poll:?}");
    let _ = fetch_timeline_core(&a.state);
    let after_timeline: Vec<String> = a
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .filter(|n| n.kind == "like")
        .map(|n| n.id.clone())
        .collect();
    assert_eq!(
        after_timeline, after_poll,
        "タイムライン同期で同じいいね通知が増えない"
    );
}

/// タイムライン同期が先に届いても、後からの Notice でいいね通知が増えないこと。
#[test]
fn e2e_like_notification_timeline_first_then_notice() {
    let node = start_node();
    let a = device("lka2", &node);
    let b = device("lkb2", &node);
    let _a_hex = create_account(&a, &node, "Alice");
    let b_hex = create_account(&b, &node, "Bob");
    add_contact_core(&a.state, &b_hex).unwrap();
    let post = social::publish_post_core(&a.state, "like target 2", Vec::new()).unwrap();
    let key = social::cached_key(&post);
    social::react_post_core(&b.state, key, "like".into()).unwrap();
    let _ = fetch_timeline_core(&a.state);
    let has_bob_post = a
        .state
        .app_data
        .lock()
        .unwrap()
        .timeline
        .iter()
        .any(|p| p.author_hex == b_hex);
    assert!(has_bob_post, "タイムライン同期で Bob の反応投稿が届く");
    let after_timeline: Vec<String> = a
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .filter(|n| n.kind == "like")
        .map(|n| n.id.clone())
        .collect();
    assert_eq!(after_timeline.len(), 1, "タイムライン経路で 1 件: {after_timeline:?}");
    let _ = poll_messages_core(&a.state);
    let after_poll: Vec<String> = a
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .filter(|n| n.kind == "like")
        .map(|n| n.id.clone())
        .collect();
    assert_eq!(after_poll, after_timeline, "Notice 経路で増えない");
}

/// いいね→取り消し→いいね(再反応)で、同じ相手の同じ投稿への通知が増えないこと。
#[test]
fn e2e_relike_does_not_add_duplicate_like_notification() {
    let node = start_node();
    let a = device("lka3", &node);
    let b = device("lkb3", &node);
    let _a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    let post = social::publish_post_core(&a.state, "like target 3", Vec::new()).unwrap();
    let key = social::cached_key(&post);
    social::react_post_core(&b.state, key.clone(), "like".into()).unwrap();
    let _ = poll_messages_core(&a.state);
    social::react_post_core(&b.state, key.clone(), "unlike".into()).unwrap();
    let _ = poll_messages_core(&a.state);
    social::react_post_core(&b.state, key, "like".into()).unwrap();
    let _ = poll_messages_core(&a.state);
    let likes: Vec<String> = a
        .state
        .app_data
        .lock()
        .unwrap()
        .notifications
        .iter()
        .filter(|n| n.kind == "like")
        .map(|n| n.id.clone())
        .collect();
    assert_eq!(likes.len(), 1, "再いいねで通知が増えない: {likes:?}");
}

/// 新しい通知が届いたポーリングだけが notifications_changed を立て、通知画面が即座に更新できること。
#[test]
fn poll_reports_notifications_changed_only_when_notifications_change() {
    let node = start_node();
    let a = device("pna", &node);
    let b = device("pnb", &node);
    let _a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    let post = social::publish_post_core(&a.state, "notify target", Vec::new()).unwrap();
    let key = social::cached_key(&post);
    let quiet = poll_messages_core(&a.state).unwrap();
    assert!(!quiet.notifications_changed, "変化がない巡回では立てない");
    social::react_post_core(&b.state, key, "like".into()).unwrap();
    let changed = poll_messages_core(&a.state).unwrap();
    assert!(changed.notifications_changed, "いいね通知が届いた巡回で立てる");
    let items = social::list_notifications_core(&a.state).unwrap();
    let like = items.iter().find(|n| n.kind == "like").expect("like notif");
    assert_eq!(like.post_preview, "notify target", "通知欄に対象投稿の抜粋を返す");
    let after = poll_messages_core(&a.state).unwrap();
    assert!(!after.notifications_changed, "同じ通知は再び立てない");
}

/// ポーリングの外(タイムライン同期など)で増えた通知も、次のポーリングが 1 回だけ
/// 変化として拾う(通知タブ・バッジの更新漏れを防ぐ)。通知の追加ごとに変更世代が進む。
#[test]
fn poll_reports_notifications_added_outside_poll_once() {
    let node = start_node();
    let a = device("nra", &node);
    let _a_hex = create_account(&a, &node, "Alice");
    let quiet = poll_messages_core(&a.state).unwrap();
    assert!(!quiet.notifications_changed, "変化がない巡回では立てない");
    let rev0 = a.state.app_data.lock().unwrap().notif_rev;
    with_app_data(&a.state, |d| {
        social::push_notif(
            d,
            Notif {
                id: "like:outside-poll".into(),
                kind: "like".into(),
                actor_hex: "ab".repeat(32),
                post_key: String::new(),
                text: String::new(),
                at: now(),
                event_at: 0,
            },
        );
    })
    .unwrap();
    assert_eq!(
        a.state.app_data.lock().unwrap().notif_rev,
        rev0 + 1,
        "通知の追加で変更世代が進む"
    );
    let changed = poll_messages_core(&a.state).unwrap();
    assert!(
        changed.notifications_changed,
        "ポーリング外で増えた通知も次の巡回で拾う"
    );
    let again = poll_messages_core(&a.state).unwrap();
    assert!(!again.notifications_changed, "同じ変化は二度知らせない");
}

/// 接続できない間は、確かめられない通知クレームの試行回数を消費しない
/// (オフラインのまま時間が経っても正規の通知が消えない)。
#[test]
fn unreachable_nodes_do_not_consume_claim_attempts() {
    // アカウントは生きたノードで作り、そのあと接続できないアドレスへ繋ぎ替える
    // (不正なアドレスは接続が即失敗するので、テストを待たせずに接続不可を再現できる)。
    let live = start_node();
    let a = device("offline-claim-a", &live);
    let _a_hex = create_account(&a, &live, "OfflineA");
    let claim = social::Claim::Follow("ab".repeat(32), "cd".repeat(32));
    with_app_data(&a.state, |d| {
        d.nodes = vec!["invalid-node-addr".to_string()];
        d.discovered_nodes.clear();
        d.lookup_nodes.clear();
        d.pending_claims.push(claim.clone());
    })
    .unwrap();
    for _ in 0..16 {
        // 上限(6 回)を大きく超える回数試し直しても、通信できない間は残る。
        let _ = social::process_claims_with(&a.state, true);
    }
    assert!(
        a.state
            .app_data
            .lock()
            .unwrap()
            .pending_claims
            .contains(&claim),
        "接続不可の間は試行上限で捨てられない"
    );
}

/// Vault バックアップの書き出しと復元(ブラウザ版のストレージ対策)。
/// バックアップは暗号化されており、正しいパスワードでのみ別の端末状態へ復元できる。
#[test]
fn e2e_vault_backup_export_import_roundtrip() {
    let node = start_node();
    let a = device("bka", &node);
    let account = create_account(&a, &node, "BackupUser");
    let info = crate::prepare_vault_backup_core(&a.state).unwrap();
    let bytes = crate::take_vault_backup_core(&a.state);
    assert_eq!(bytes.len(), info.size);
    assert!(bytes.len() > 32);
    assert!(
        !bytes.windows(b"BackupUser".len()).any(|w| w == b"BackupUser"),
        "バックアップは平文の表示名を含まない"
    );
    // 取り出したバックアップは一度きり。
    assert!(crate::take_vault_backup_core(&a.state).is_empty());

    let b = device("bkb", &node);
    let wrong = crate::import_vault_backup_core(
        &b.state,
        &bytes,
        Zeroizing::new("wrongpass".into()),
    );
    assert_eq!(wrong.unwrap_err(), "wrong password");
    let hex = crate::import_vault_backup_core(
        &b.state,
        &bytes,
        Zeroizing::new(PASSWORD.into()),
    )
    .unwrap();
    assert_eq!(hex, account);
    assert_eq!(account_hex(&b), account);
    assert_eq!(b.state.app_data.lock().unwrap().profile_name, "BackupUser");
    // 同じアカウントの二重取り込みは拒否する。
    let again = crate::import_vault_backup_core(
        &b.state,
        &bytes,
        Zeroizing::new(PASSWORD.into()),
    );
    assert_eq!(again.unwrap_err(), "account exists");
}

/// メンバーのシード配布を名簿更新と取り違えない(配布の再送ループ回帰)。
#[test]
fn e2e_member_seed_distribution_does_not_restart_own_seed_distribution() {
    let node = start_node();
    let a = device("seedstorma", &node);
    let b = device("seedstormb", &node);
    let _a_hex = create_account(&a, &node, "SeedStormA");
    let b_hex = create_account(&b, &node, "SeedStormB");
    let (_gid, ghex) = accepted_group(&a, &b, &b_hex);
    // accepted_group の最後で A は B のシード配布を受理している。
    // これは名簿更新ではないので、A の再配布保留が立ってはいけない。
    let a_pending = a
        .state
        .app_data
        .lock()
        .unwrap()
        .pending_seed_groups
        .iter()
        .filter(|p| p.group_hex == ghex)
        .count();
    assert_eq!(
        a_pending, 0,
        "member seed distribution must not be treated as a roster update"
    );
    let r = poll_messages_core(&a.state).unwrap();
    assert_eq!(r.received, 0, "A must not send another seed distribution");
}

/// 受信した本文が上限を超える DM は復号しても記録しない(保存領域の枯渇防止)。
#[test]
fn e2e_oversized_dm_body_is_dropped() {
    let node = start_node();
    let a = device("bigbodya", &node);
    let b = device("bigbodyb", &node);
    let _a_hex = create_account(&a, &node, "BigBodyA");
    let b_hex = create_account(&b, &node, "BigBodyB");
    add_contact_core(&a.state, &b_hex).unwrap();
    let own = own_node_addrs(&a.state);
    let nodes = a
        .state
        .app_data
        .lock()
        .map(|d| effective_nodes(&d, &own))
        .unwrap();
    let route = NetRoute::capture(&a.state).unwrap();
    let account = hex_to_account(&b_hex).unwrap();
    let jobs = discover_peer_devices(&a.state, &nodes, &account, now(), route).unwrap();
    assert!(!jobs.is_empty());
    let now_t = now();
    let big = "x".repeat(MAX_MESSAGE_BYTES + 1);
    let mut delivered = 0usize;
    for job in &jobs {
        let blob = with_client(&a.state, |c| {
            let meta = social::AppMeta {
                sacct: Some(hex_encode(&c.account().account_id())),
                ..Default::default()
            }
            .encode();
            c.send_text_with_app(&job.peer, &big, meta, now_t)
                .map_err(|_| "send failed".to_string())
        })
        .unwrap();
        delivered += deposit_to_dests(&a.state, &job.dests, &blob, now_t + 3600, route);
    }
    assert!(delivered > 0, "big DM must reach the node");
    let r = poll_messages_core(&b.state).unwrap();
    assert_eq!(r.received, 0, "oversized body must be dropped");
    assert!(
        messages(&b).is_empty(),
        "oversized body must not be stored: {:?}",
        messages(&b).iter().map(|m| m.body.len()).collect::<Vec<_>>()
    );
}

#[test]
fn e2e_pending_full_envelopes_are_not_acked_and_stay_on_node() {
    // 保留バッファ(256 件)が満杯で PendingFull(一時的エラー)が返ったエンベロープは、
    // 永続化後の ack 対象から外れてノードに残り、後から再取得できること。
    let node = start_node();
    let b = device("pf-bob", &node);
    let b_hex = create_account(&b, &node, "Bob");
    let _ = b_hex;
    poll_messages_core(&b.state).unwrap();

    // 送信者 1 人から、初期メッセージ 1 件 + 通常ラチェットメッセージ 320 件を作る。
    // 初期メッセージを送ってから通常分だけを B に届けると、B には 1 つのセッションが
    // できるだけで 320 件の通常分は別セッション(存在しない)扱いで保留に入る。
    let na = kamelio_core::account::Account::create(now()).unwrap();
    let mut sender = Client::new(na.account, 5, 5);
    let bob_peer = with_client(&b.state, |c| {
        let bundle = c.issue_bundle(1, now(), now() + 86400).map_err(|e| format!("{e:?}"))?;
        Ok(PeerDevice {
            account: c.account().account_id(),
            device_id: c.account().device().device_id(),
            ikx_public: c.account().device().ikx_secret().public_key(),
            bundle,
        })
    })
    .unwrap();
    // 最初の 1 通で送信者側のセッションを確立し、残りを通常ラチェットメッセージにする。
    let init_blob = sender.send_text(&bob_peer, "init", now()).unwrap();
    // MAX_SKIP(512) より先の通常ラチェットメッセージを 320 件用意する。
    let total = 512usize + 350;
    let mut all = Vec::new();
    for i in 0..total {
        all.push(sender.send_text(&bob_peer, &format!("m{i}"), now()).unwrap());
    }
    // 初期メッセージは先に B へ届けてセッションを確立させる。
    {
        let (mbox, _) = with_client(&b.state, |c| {
            let master = *c.account().device().mailbox_master();
            let mbox = kamelio_net::protocol::mailbox_id_for(&master, node.as_bytes()).to_vec();
            Ok((mbox, master))
        })
        .unwrap();
        let mut c0 = NodeClient::connect(&node).unwrap();
        c0.deposit(&mbox, &init_blob, now() + 3600).unwrap();
        poll_messages_core(&b.state).unwrap();
    }
    // そのうえで MAX_SKIP より先の通常ラチェットメッセージだけを 320 件届けると、
    // B の既知チェーンに属するのに ChainTooFarAhead で 320 件とも保留される。
    let skip = total - 320;
    let blobs = all.split_off(skip);

    // B のメールボックス(アドレスの mbox)へ預け入れる。
    let (mbox, master) = with_client(&b.state, |c| {
        let master = *c.account().device().mailbox_master();
        let mbox = kamelio_net::protocol::mailbox_id_for(&master, node.as_bytes()).to_vec();
        Ok((mbox, master))
    })
    .unwrap();
    let mut conn = NodeClient::connect(&node).unwrap();
    for blob in &blobs {
        conn.deposit(&mbox, blob, now() + 3600).unwrap();
    }

    // 1 回の poll は最大 64 封筒なので、256 件が既知チェーンの保留に入るまで
    // 4 回 poll する(各 64 件は永続化後に ack される)。
    for _ in 0..4 {
        let r = poll_messages_core(&b.state).unwrap();
        assert_eq!(r.errors, 0, "expected 0 user-facing errors, got {}", r.errors);
    }
    assert_eq!(with_client(&b.state, |c| Ok(c.pending_count())).unwrap(), 256);
    // 5 回目は残り 64 件が PendingFull(ack されずノードに残る)。利用者に
    // 見せる受信エラー(errors)には数えない。
    let r = poll_messages_core(&b.state).unwrap();
    assert_eq!(r.errors, 0, "expected 0 user-facing errors, got {}", r.errors);

    // ノードに 64 件が残っていること(読み取りケイパビリティで fetch)。
    let fetch_remaining = || {
        let cap =
            mailbox::derive_capability(&master, node.as_bytes(), &mbox, MailboxOp::Read).unwrap();
        let mut conn2 = NodeClient::connect(&node).unwrap();
        let (ch, exp) = conn2.challenge().unwrap();
        let proof = mailbox::prove(&cap, &mbox, &mailbox::ProofRequest::Read, &ch, exp);
        conn2.fetch(&mbox, &proof, &ch, exp).unwrap()
    };
    assert_eq!(
        fetch_remaining().len(),
        64,
        "deferred envelopes must remain on the node"
    );
    // 2 回目の poll は上限まで再試行し、それでも PendingFull(保留バッファがまだ満杯)。
    poll_messages_core(&b.state).unwrap();
    assert_eq!(
        fetch_remaining().len(),
        64,
        "still-full pending may retry for a bounded poll"
    );
    // 上限回数に達しても最低猶予時間(実時間)内は ack せず未 ack のまま待つ。
    poll_messages_core(&b.state).unwrap();
    assert_eq!(
        fetch_remaining().len(),
        64,
        "minimum wall-clock grace must delay the forced ack"
    );
    // 猶予時間を過ぎたことにして次を poll すると、再復号せず ack してノードから消す。
    if let Ok(mut memo) = b.state.deferred_envelopes.lock() {
        for (first, _) in memo.values_mut() {
            *first = first.saturating_sub(DEFERRED_ENVELOPE_MIN_GRACE_SECS + 1);
        }
    }
    poll_messages_core(&b.state).unwrap();
    assert_eq!(
        fetch_remaining().len(),
        0,
        "deferred envelopes must be drained after the bounded retry"
    );
}

#[test]
fn e2e_bundle_dirty_retry_advances_epoch_and_publishes() {
    let node = start_node();
    let a = device("bundle-epoch", &node);
    create_account(&a, &node, "Alice");
    poll_messages_core(&a.state).unwrap();

    let (aid, dev_id) = with_client(&a.state, |c| {
        Ok((c.account().account_id(), c.account().device().device_id()))
    })
    .unwrap();
    let mut key = Vec::new();
    key.extend_from_slice(&aid);
    key.extend_from_slice(&dev_id);

    // dirty 再試行(在庫補充なし)を 2 回連続で実行しても版が進み公開される。
    for _ in 0..2 {
        with_app_data(&a.state, |d| {
            d.bundle_epoch = d.bundle_epoch.max(1);
            d.bundle_dirty = true;
            d.last_identity_publish = now();
        })
        .unwrap();
        refresh_bundle_if_consumed(&a.state).unwrap();
    }

    let mut conn = NodeClient::connect(&node).unwrap();
    let (ver, bytes) = conn
        .get_object(kamelio_net::protocol::objkind::BUNDLE, &key)
        .unwrap()
        .expect("bundle must be published on node");
    let published = kamelio_core::prekey::PrekeyBundle::decode(&bytes).unwrap();
    assert_eq!(ver, published.epoch);
    assert!(published.epoch >= 3, "epoch must advance on dirty retries: {}", published.epoch);
    assert!(!a.state.app_data.lock().unwrap().bundle_dirty);
}

/// 識別情報の公開中に、より新しい epoch のバンドルがノードに先に置かれていた
/// (並行するバンドル再公開が追い越した)場合でも、VersionRollback で公開全体を
/// 失敗扱いにせず、メールボックス登録と dirty の後始末を完了する。
#[test]
fn e2e_identity_publish_handles_bundle_version_rollback_and_registers() {
    let node1 = start_node();
    let node2 = start_node();
    let a = device("idrollback", &node1);
    create_account(&a, &node1, "IdRollback");
    // まだメールボックスを登録していない別ノードへ切り替える(登録が飛ばされて
    // いないかを確かめられるようにする)。
    with_app_data(&a.state, |d| d.nodes = vec![node2.clone()]).unwrap();
    let (aid, dev_id) = with_client(&a.state, |c| {
        Ok((c.account().account_id(), c.account().device().device_id()))
    })
    .unwrap();
    let mut key = Vec::new();
    key.extend_from_slice(&aid);
    key.extend_from_slice(&dev_id);
    let local_epoch = a.state.app_data.lock().unwrap().bundle_epoch;
    let newer_epoch = local_epoch + 1;
    let (newer_bytes, expires) = with_client(&a.state, |c| {
        let expires = now() + OBJECT_TTL_SECS;
        let b = c
            .issue_bundle(newer_epoch, now(), expires)
            .map_err(|e| format!("{e:?}"))?;
        Ok((b.encode().map_err(|e| format!("{e:?}"))?, expires))
    })
    .unwrap();
    // 先に新しい epoch のバンドルをノードへ置いておく(追い越しを再現)。
    NodeClient::connect(&node2)
        .unwrap()
        .put_object(
            kamelio_net::protocol::objkind::BUNDLE,
            &key,
            newer_epoch,
            &newer_bytes,
            expires,
        )
        .unwrap();
    with_app_data(&a.state, |d| d.identity_dirty = true).unwrap();

    // 識別情報の公開は成功し、バンドルの VersionRollback で失敗扱いにならない。
    publish_identity_core(&a.state, None)
        .expect("bundle rollback must not fail the whole identity publication");
    {
        let d = a.state.app_data.lock().unwrap();
        assert!(!d.identity_dirty, "identity dirty must be cleared on success");
        assert!(
            d.bundle_dirty,
            "bundle_dirty must remain so the newer bundle is retried durably"
        );
        assert!(d.own_dl_published > 0);
    }
    // メールボックス登録まで到達している(未登録なら別ケイパビリティの登録が通る)。
    let mbox = with_client(&a.state, |c| {
        let master = *c.account().device().mailbox_master();
        Ok(kamelio_net::protocol::mailbox_id_for(&master, node2.as_bytes()).to_vec())
    })
    .unwrap();
    let r = NodeClient::connect(&node2).unwrap().register(
        &mbox,
        &[0u8; 32],
        &[0u8; 32],
        &[0u8; 32],
    );
    assert!(
        matches!(
            r,
            Err(kamelio_net::client::NetError::NodeError(_))
        ),
        "mailbox must already be registered; got {r:?}"
    );

    // 次の補充/再公開で pre-existing より大きい epoch を出し、dirty を下ろす。
    refresh_bundle_if_consumed(&a.state).unwrap();
    let (ver, _) = NodeClient::connect(&node2)
        .unwrap()
        .get_object(kamelio_net::protocol::objkind::BUNDLE, &key)
        .unwrap()
        .expect("bundle on node");
    assert_eq!(ver, newer_epoch + 1);
    assert!(!a.state.app_data.lock().unwrap().bundle_dirty);
}

/// バンドル再公開は確定・永続化のあとロックを手放してからネットワークへ出る
/// (ネットワーク往復の間、他の公開・設定操作を publish_lock で止めない)。
#[test]
fn refresh_bundle_does_not_hold_publish_lock_across_network() {
    let node = start_node();
    let a = device("bundlelock", &node);
    create_account(&a, &node, "Alice");
    // 接続を受けたら解放まで応答しない偽ノード。put_object を待たせる。
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fake = listener.local_addr().unwrap().to_string();
    let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let server = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let _ = accepted_tx.send(());
            let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
            drop(stream);
        }
    });
    with_app_data(&a.state, |d| {
        d.nodes = vec![fake.clone()];
        d.bundle_epoch = d.bundle_epoch.max(1);
        d.bundle_dirty = true;
        d.last_identity_publish = now();
    })
    .unwrap();
    let (lock_was_free, result) = std::thread::scope(|scope| {
        let state = &a.state;
        let worker = scope.spawn(move || refresh_bundle_if_consumed(state));
        accepted_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("偽ノードが接続を受ける");
        let lock_was_free = state.publish_lock.try_lock().is_ok();
        let _ = release_tx.send(());
        let result = worker.join().unwrap();
        (lock_was_free, result)
    });
    let _ = server.join();
    assert!(
        lock_was_free,
        "ネットワーク送信中に publish_lock を持ち越さない"
    );
    assert!(result.is_err(), "応答しない偽ノードへの公開は失敗する");
}

#[test]
fn envelope_work_dedupes_duplicate_ids_across_nodes_and_keeps_priority() {
    let id = |b: u8| {
        let mut x = [0u8; 32];
        x[0] = b;
        x
    };
    let fetched = vec![vec![id(1), id(2)], vec![id(1), id(3)]];
    let mut priority = std::collections::HashMap::new();
    priority.insert(id(3), 1u64);
    priority.insert(id(2), 2u64);
    let work = plan_envelope_work(&fetched, &priority);
    assert_eq!(work.len(), 3, "duplicate id across nodes must be processed once");
    assert_eq!(work[0], (1, 1, id(3)), "prioritized id first");
    assert_eq!(work[1].2, id(2), "next prioritized id");
    assert_eq!(work[2].2, id(1));
    assert_eq!(work.iter().filter(|(_, _, x)| *x == id(1)).count(), 1);
}

#[test]
fn clear_delivered_dissolve_tracks_new_undelivered_devices() {
    let a = device("dissolve-clear", "127.0.0.1:1");
    let na = kamelio_core::account::Account::create(now()).unwrap();
    let entropy = na.recovery_phrase.to_entropy().unwrap();
    let client = Client::new(na.account, 5, 5);
    crate::install_new_account(
        &a.state,
        client,
        entropy,
        Zeroizing::new(PASSWORD.into()),
        AppData::new(),
    )
    .unwrap();
    let ghex = "ab".repeat(32);
    let acc = "cd".repeat(32);
    let d1 = format!("{acc}:{}", "01".repeat(16));
    let d2 = format!("{acc}:{}", "02".repeat(16));
    with_app_data(&a.state, |d| {
        d.pending_group_dissolves.push(PendingGroupDissolve {
            group_hex: ghex.clone(),
            payload: Vec::new(),
            accounts: Vec::new(),
            devices: vec![d1.clone()],
            started: now(),
            last_attempt: now(),
        });
    })
    .unwrap();
    let mut resolved = std::collections::HashMap::new();
    resolved.insert(acc.clone(), vec![d1.clone(), d2.clone()]);
    // d1 だけ届き、新しく増えた d2 が未達の場合は d2 を未達端末として残す。
    let delivered1: std::collections::HashSet<String> = [d1.clone()].into_iter().collect();
    groups::clear_delivered_dissolve(
        &a.state,
        gen_of(&a.state),
        &ghex,
        &delivered1,
        &resolved,
    )
    .unwrap();
    {
        let d = a.state.app_data.lock().unwrap();
        assert_eq!(d.pending_group_dissolves.len(), 1, "new undelivered device must keep the entry");
        assert_eq!(d.pending_group_dissolves[0].devices, vec![d2.clone()]);
    }
    // 一部端末の発見しか返らなくても、既存の未達端末(d2)を消さない。
    let partial_resolved = {
        let mut m = std::collections::HashMap::new();
        m.insert(acc.clone(), vec![d1.clone()]);
        m
    };
    groups::clear_delivered_dissolve(
        &a.state,
        gen_of(&a.state),
        &ghex,
        &delivered1,
        &partial_resolved,
    )
    .unwrap();
    {
        let d = a.state.app_data.lock().unwrap();
        assert_eq!(d.pending_group_dissolves.len(), 1);
        assert_eq!(
            d.pending_group_dissolves[0].devices,
            vec![d2.clone()],
            "partial discovery must not drop a pending undelivered device"
        );
    }
    // 再送では見つかった全端末へ配るので、d1・d2 の両方へ届いたら項目は消える。
    let delivered2: std::collections::HashSet<String> =
        [d1.clone(), d2.clone()].into_iter().collect();
    groups::clear_delivered_dissolve(
        &a.state,
        gen_of(&a.state),
        &ghex,
        &delivered2,
        &resolved,
    )
    .unwrap();
    assert!(a.state.app_data.lock().unwrap().pending_group_dissolves.is_empty());
}

#[test]
fn e2e_creator_leave_dissolves_group_for_all_members_and_recovers_undelivered() {
    let node = start_node();
    let a = device("dissolve-a", &node);
    let b = device("dissolve-b", &node);
    let c = device("dissolve-c", &node);
    let a_hex = create_account(&a, &node, "A");
    let b_hex = create_account(&b, &node, "B");
    let c_hex = create_account(&c, &node, "C");
    let _ = a_hex;

    let gid = with_client(&a.state, |cl| Ok(cl.create_group())).unwrap();
    let ghex = hex_encode(&gid);
    for member_hex in [&b_hex, &c_hex] {
    invite_to_group_core(&a.state, ghex.clone(), member_hex.clone()).unwrap();
    }
    for m in [&b, &c] {
    poll_messages_core(&m.state).unwrap();
    groups::accept_group_invite_core(&m.state, &ghex).unwrap();
    poll_messages_core(&m.state).unwrap();
    }
    poll_messages_core(&a.state).unwrap();
    poll_messages_core(&b.state).unwrap();
    poll_messages_core(&c.state).unwrap();
    assert!(with_client(&b.state, |cl| Ok(cl.group_ids().contains(&gid))).unwrap());
    assert!(with_client(&c.state, |cl| Ok(cl.group_ids().contains(&gid))).unwrap());

    groups::leave_group_core(&a.state, &ghex).unwrap();
    assert!(!with_client(&a.state, |cl| Ok(cl.group_ids().contains(&gid))).unwrap());
    assert!(a.state.app_data.lock().unwrap().pending_group_dissolves.is_empty());

    for m in [&b, &c] {
    poll_messages_core(&m.state).unwrap();
        assert!(!with_client(&m.state, |cl| Ok(cl.group_ids().contains(&gid))).unwrap());
        assert!(m
            .state
            .app_data
            .lock()
            .unwrap()
            .notifications
            .iter()
            .any(|n| n.kind == "group_removed" && n.text == ghex));
    }

    // 未達キューに残った解散通知が再送で届き、キューから外れること。
    let a2 = device("dissolve-a2", &node);
    let b2 = device("dissolve-b2", &node);
    create_account(&a2, &node, "A2");
    let b2_hex = create_account(&b2, &node, "B2");
    let gid2 = with_client(&a2.state, |cl| Ok(cl.create_group())).unwrap();
    let ghex2 = hex_encode(&gid2);
    invite_to_group_core(&a2.state, ghex2.clone(), b2_hex.clone()).unwrap();
    poll_messages_core(&b2.state).unwrap();
    groups::accept_group_invite_core(&b2.state, &ghex2).unwrap();
    poll_messages_core(&b2.state).unwrap();
    poll_messages_core(&a2.state).unwrap();
    assert!(with_client(&b2.state, |cl| Ok(cl.group_ids().contains(&gid2))).unwrap());

    // payload は正常に作成できるが、未達キューに偽装して last_attempt = 0 で再送させる。
    let payload = with_client(&a2.state, |cl| {
        cl.prepare_group_dissolve(&gid2).map_err(|e| format!("{e:?}"))
    })
    .unwrap();
    groups::leave_group_core(&a2.state, &ghex2).unwrap();
    with_app_data(&a2.state, |d| {
        d.pending_group_dissolves.push(PendingGroupDissolve {
            group_hex: ghex2.clone(),
            payload,
            accounts: vec![b2_hex.clone()],
            devices: Vec::new(),
            started: now(),
            last_attempt: 0,
        });
    })
    .unwrap();
    {
    let _persist = a2.state.persist_lock.lock().unwrap();
        crate::persist_vault_locked(&a2.state).unwrap();
    }
    {
    let d = a2.state.app_data.lock().unwrap();
    let back = app_data_from_cbor(&app_data_to_cbor(&d));
        assert_eq!(back.pending_group_dissolves.len(), 1);
        assert_eq!(back.pending_group_dissolves[0].accounts.len(), 1);
    }
    poll_messages_core(&a2.state).unwrap();
    assert!(a2.state.app_data.lock().unwrap().pending_group_dissolves.is_empty());
    poll_messages_core(&b2.state).unwrap();
    assert!(!with_client(&b2.state, |cl| Ok(cl.group_ids().contains(&gid2))).unwrap());
}

#[test]
fn e2e_user_page_paginates_older_posts() {
    let node = start_node();
    let a = device("up-a", &node);
    let b = device("up-b", &node);
    let a_hex = create_account(&a, &node, "Alice");
    let _b_hex = create_account(&b, &node, "Bob");
    for i in 0..23 {
        social::publish_post_core(&a.state, &format!("post {i}"), Vec::new()).unwrap();
    }
    // フォロー中で手元のタイムラインに全投稿がある状態でも、1 ページ目は
    // ネットワークの 20 件だけを返し、続きのページと重複させない。
    add_contact_core(&b.state, &a_hex).unwrap();
    let timeline = fetch_timeline_core(&b.state).unwrap();
    assert_eq!(timeline.len(), 23);

    let first = social::fetch_user_core(&b.state, a_hex.clone()).unwrap();
    assert_eq!(first.posts.len(), 20);
    let cursor = first.next.clone().expect("older posts cursor");
    let second = social::fetch_user_posts_core(&b.state, a_hex.clone(), cursor).unwrap();
    assert_eq!(second.posts.len(), 3);
    assert!(second.next.is_none());

    let mut bodies: Vec<String> = first
        .posts
        .iter()
        .chain(second.posts.iter())
        .map(|p| p.body.clone())
        .collect();
    bodies.sort();
    let mut expected: Vec<String> = (0..23).map(|i| format!("post {i}")).collect();
    expected.sort();
    assert_eq!(bodies, expected);
    assert!(social::fetch_user_posts_core(&b.state, a_hex, "bad cursor".into()).is_err());
}

#[test]
fn enforce_cbor_budget_trims_non_history_fields_under_limit() {
    let mut d = AppData::new();
    // 履歴系は空のまま、モデレーションの購読リスト target や通知などの非履歴項目を膨らませる。
    d.mod_list_states.push(StoredModListState {
        account_hex: "11".repeat(32),
        seq: 1,
        targets: (0..120_000usize)
            .map(|i| ("account".to_string(), format!("{i:064x}")))
            .collect(),
    });
    assert!(app_data_to_cbor(&d).len() > 8 * 1024 * 1024);
    let encoded = enforce_cbor_budget(&mut d);
    assert!(encoded.len() <= 8 * 1024 * 1024, "len = {}", encoded.len());
}

/// best_mode の一括取得は同じ (キー, 内容) を再検証せず、版が違えば比較して新しい方を採る。
#[test]
fn fetch_objects_verified_best_skips_identical_rechecks_and_keeps_newest() {
    let node1 = start_node();
    let node2 = start_node();
    let kind = kamelio_net::protocol::objkind::PROFILE;
    let key = vec![0x5Au8; 32];
    let a = vec![1u8, 0, 0, 0];
    let b = vec![2u8, 0, 0, 0];
    let expires = now() + 3600;
    let mut c1 = NodeClient::connect(&node1).unwrap();
    let mut c2 = NodeClient::connect(&node2).unwrap();
    c1.put_object(kind, &key, 1, &a, expires).unwrap();
    c2.put_object(kind, &key, 1, &a, expires).unwrap();

    let d = device("verifybest", &node1);
    let route = NetRoute::from_data(&d.state.app_data.lock().unwrap());
    let addrs = vec![node1.clone(), node2.clone()];
    let calls = std::cell::Cell::new(0usize);
    let verify = |k: &[u8], bytes: &[u8]| -> Option<u64> {
        calls.set(calls.get() + 1);
        (k == key.as_slice() && bytes == a.as_slice()).then_some(1)
    };
    let mut conns = NodeConns::new(&d.state, &addrs, route);
    let (out, incomplete) = conns.fetch_objects_verified_best(
        kind,
        std::slice::from_ref(&key),
        &verify,
        |new: &u64, old: &u64| new > old,
    );
    assert_eq!(calls.get(), 1, "同じ内容はノード数ぶん再検証しない");
    assert_eq!(out.get(&key), Some(&1));
    assert!(!incomplete);

    // 別ノードが新しい版を返した場合は検証して版を比べ、新しい方を採る。
    c2.put_object(kind, &key, 2, &b, expires).unwrap();
    let calls = std::cell::Cell::new(0usize);
    let verify = |k: &[u8], bytes: &[u8]| -> Option<u64> {
        calls.set(calls.get() + 1);
        (k == key.as_slice() && (bytes == a.as_slice() || bytes == b.as_slice()))
            .then_some(bytes[0] as u64)
    };
    let mut conns = NodeConns::new(&d.state, &addrs, route);
    let (out, incomplete) = conns.fetch_objects_verified_best(
        kind,
        std::slice::from_ref(&key),
        &verify,
        |new: &u64, old: &u64| new > old,
    );
    assert_eq!(calls.get(), 2, "内容が違えばそれぞれ検証する");
    assert_eq!(out.get(&key), Some(&2), "新しい版を採用する");
    assert!(!incomplete);
}

/// poll 以外の経路(消えるメッセージの設定変更)で期限切れを消しても、
/// dirty を立てて保存失敗時は次の poll で永続化をやり直す。OS 通知待ち行列も剪定する。
#[test]
fn non_poll_purge_marks_dirty_and_retries_after_persist_failure() {
    let node = start_node();
    let a = device("purgenonpoll", &node);
    let _a_hex = create_account(&a, &node, "PurgeNonPoll");
    let old_peer = "aa".repeat(32);
    let new_peer = "cc".repeat(32);
    let stale_notif = Notif {
        id: format!("dm:{old_peer}"),
        kind: "dm".into(),
        actor_hex: old_peer.clone(),
        post_key: String::new(),
        text: "期限切れの本文".into(),
        at: 300,
        event_at: 200,
    };
    with_app_data(&a.state, |d| {
        d.dm_disappear_secs = vec![(old_peer.clone(), 86_400, 100)];
        d.messages.push(StoredMessage {
            id: "expired-nonpoll".into(),
            peer_hex: old_peer.clone(),
            from_me: false,
            body: "期限切れ".into(),
            at: 200,
            atts: Vec::new(),
            unsent: false,
        });
        d.notifications.push(stale_notif.clone());
    })
    .unwrap();
    crate::persist_vault(&a.state).unwrap();
    a.state
        .os_notifs
        .lock()
        .unwrap()
        .push(stale_notif.clone());

    // 保存に失敗させる。設定変更経路でもメモリからは消え、dirty が残る。
    let saved_client = a.state.client.lock().unwrap().take();
    assert!(saved_client.is_some());
    assert!(extras::set_dm_disappear_core(&a.state, &new_peer, 86_400).is_err());
    {
        let d = a.state.app_data.lock().unwrap();
        assert!(d.messages.is_empty(), "メモリからは期限切れを除く");
        assert!(d.notifications.is_empty(), "通知一覧からも期限切れを除く");
        assert!(d.expired_purge_dirty, "再試行用の印を残す");
    }
    // ディスク上の Vault にはまだ古いメッセージが残る(保存失敗)。
    let vault_path = crate::active_vault_path(&a.state);
    {
        let reloaded = AppState::new(a.dir.clone(), vault_path.clone(), None);
        let _persist = reloaded.persist_lock.lock().unwrap();
        crate::open_and_install_locked(
            &reloaded,
            &vault_path,
            None,
            Zeroizing::new(PASSWORD.into()),
            false,
        )
        .unwrap();
        assert_eq!(reloaded.app_data.lock().unwrap().messages.len(), 1);
    }

    // 端末を戻して非 poll 経路の設定変更をやり直すと、同じ persist で dirty も下りる。
    *a.state.client.lock().unwrap() = saved_client;
    extras::set_dm_disappear_core(&a.state, &new_peer, 86_400).unwrap();
    {
        let d = a.state.app_data.lock().unwrap();
        assert!(!d.expired_purge_dirty, "永続化成功で dirty を下ろす");
        assert!(d.messages.is_empty());
        assert!(d.notifications.is_empty());
    }
    assert!(
        !a.state
            .os_notifs
            .lock()
            .unwrap()
            .iter()
            .any(|n| n.kind == "dm"),
        "表示前の OS 通知待ち行列からも期限切れの抜粋を外す"
    );

    // 読み直しても期限切れメッセージは戻らない。
    let reloaded = AppState::new(a.dir.clone(), vault_path.clone(), None);
    {
        let _persist = reloaded.persist_lock.lock().unwrap();
        crate::open_and_install_locked(
            &reloaded,
            &vault_path,
            None,
            Zeroizing::new(PASSWORD.into()),
            false,
        )
        .unwrap();
    }
    assert!(reloaded.app_data.lock().unwrap().messages.is_empty());
}

/// 期限切れメッセージの消去は Vault 保存に成功するまで成功扱いにせず、次の poll で再試行する。
#[test]
fn expired_purge_persistence_failure_is_retried_and_durable() {
    let node = start_node();
    let a = device("purgeretry", &node);
    let _a_hex = create_account(&a, &node, "PurgeRetry");
    let peer = "aa".repeat(32);
    with_app_data(&a.state, |d| {
        d.dm_disappear_secs = vec![(peer.clone(), 86_400, 100)];
        d.messages.push(StoredMessage {
            id: "expired-1".into(),
            peer_hex: peer.clone(),
            from_me: false,
            body: "期限切れ".into(),
            at: 200,
            atts: Vec::new(),
            unsent: false,
        });
    })
    .unwrap();
    crate::persist_vault(&a.state).unwrap();

    // persist を失敗させる(ロック中の client を外す)。メモリからは消えるが未保存。
    let saved_client = a.state.client.lock().unwrap().take();
    assert!(saved_client.is_some());
    let gen = gen_of(&a.state);
    assert!(
        !extras::purge_expired_messages_and_persist(&a.state, gen),
        "保存に失敗した消去を成功として報告しない"
    );
    {
        let d = a.state.app_data.lock().unwrap();
        assert!(d.messages.is_empty(), "メモリからは期限切れを除く");
        assert!(d.expired_purge_dirty, "再試行用の印を残す");
    }
    // ディスク上の Vault にはまだ期限切れメッセージが残っている(保存失敗)。
    let vault_path = crate::active_vault_path(&a.state);
    {
        let reloaded = AppState::new(a.dir.clone(), vault_path.clone(), None);
        let _persist = reloaded.persist_lock.lock().unwrap();
        crate::open_and_install_locked(
            &reloaded,
            &vault_path,
            None,
            Zeroizing::new(PASSWORD.into()),
            false,
        )
        .unwrap();
        assert_eq!(
            reloaded.app_data.lock().unwrap().messages.len(),
            1,
            "失敗時は古い Vault が残る"
        );
    }

    *a.state.client.lock().unwrap() = saved_client;
    assert!(
        extras::purge_expired_messages_and_persist(&a.state, gen),
        "dirty なら次の poll で保存をやり直す"
    );
    assert!(!a.state.app_data.lock().unwrap().expired_purge_dirty);
    assert!(a.state.app_data.lock().unwrap().messages.is_empty());

    // 再試行の保存が完了しているので、読み直しても期限切れメッセージは戻らない。
    let reloaded = AppState::new(a.dir.clone(), vault_path.clone(), None);
    {
        let _persist = reloaded.persist_lock.lock().unwrap();
        crate::open_and_install_locked(
            &reloaded,
            &vault_path,
            None,
            Zeroizing::new(PASSWORD.into()),
            false,
        )
        .unwrap();
    }
    assert!(reloaded.app_data.lock().unwrap().messages.is_empty());
}
