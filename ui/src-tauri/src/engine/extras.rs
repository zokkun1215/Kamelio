// 投稿の削除・フォロワー・固定投稿・ヘッダー画像・ミュート・リスト・おすすめ。
//
// 削除: 自分の連鎖に削除の投稿(dl:<投稿キー>)を足し、ノード上の投稿は削除の印(版 2)で
// 置き換える。連鎖は書き換えられないので、削除の投稿が正本(フォロワーの手元でも消える)。
// ノードの置き換えは中身を消すための補助(put は無認証なので、第三者が元の投稿を置き直す
// ことは防げない — 置き直されても削除の投稿を見たクライアントは表示しない)。
//
// フォロワー・ミュート・リストは手元だけの情報(ノードには出さない)。ヘッダー画像と
// 固定投稿はプロフィールの拡張(objkind::PROFILE_EXT、ルート鍵で署名)で公開する。

use super::*;
use kamelio_cbor::Value;
use social::{PostInfo, UserHit};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

/// 保持するフォロワーの上限。
pub(crate) const MAX_FOLLOWERS: usize = 2000;
/// 削除した投稿のキーの保持上限。
const MAX_DELETED: usize = 4096;
const MAX_MUTED_WORDS: usize = 100;
const MAX_MUTED_WORD_CHARS: usize = 100;
const MAX_MUTED_ACCOUNTS: usize = 1000;
const MAX_LISTS: usize = 20;
const MAX_LIST_MEMBERS: usize = 50;
const MAX_LIST_NAME_CHARS: usize = 50;
/// リストのためだけに同期する(フォローしていない)アカウントの数。
pub(crate) const MAX_LIST_ONLY_SYNC: usize = 64;
/// 表示名の一時記憶の上限。
const MAX_NAME_CACHE: usize = 2000;
/// 確かめる前の通知の待ち行列の上限(超えたら古いものから捨てる)。
const MAX_PENDING_CLAIMS: usize = 256;
/// 待ち行列で反応の通知に確保する枠(フォロー・DM・招待だけで埋まらないように)。
const PENDING_NOTICE_SOFT_CAP: usize = 128;
/// フォロー外の著者からの反応通知の保留上限(検証前のフラッドで正規の通知を押し出さない)。
const MAX_PENDING_UNKNOWN_NOTICES: usize = 64;
/// フォロー外の同じ著者の反応通知の保留上限。
const MAX_PENDING_NOTICES_PER_AUTHOR: usize = 8;
/// 配布・通知が済んでいない自分の投稿の待ち行列の上限。
pub(crate) const MAX_PENDING_POSTS: usize = 64;
/// 待ち行列に置く投稿 1 件の大きさの上限(投稿は本文・参照・署名で数 KB。待ち行列全体でも
/// 2 MiB に収め、Vault のアプリデータの予算を圧迫しない)。
const MAX_PENDING_POST_BYTES: usize = 32 * 1024;
/// おすすめの件数。
const MAX_SUGGESTIONS: usize = 10;
/// 削除した投稿のノード上の置き換え(投稿ではないので、どのクライアントも検証に通らない)。
pub(crate) const DELETED_MARKER: &[u8] = kamelio_delivery::node::DELETED_MARKER;
/// 削除の印の版(投稿は常に版 1。ノードは版の小さい put を拒むので、元の投稿の再公開で
/// 戻らない。ノードの「みんなの投稿」は版 1 のものだけを載せる)。
pub(crate) const DELETED_MARKER_VERSION: u64 = kamelio_delivery::node::DELETED_MARKER_VERSION;

#[derive(Clone)]
pub struct Follower {
    pub account_hex: String,
    /// フォローの通知を確かめたときのプロフィールの表示名。
    pub name: String,
    pub at: u64,
}

/// 配布・通知が済んでいない自分の投稿(確定済み。ノードに置けたら通知を送って外す)。
#[derive(Clone)]
pub struct PendingPost {
    /// 投稿キー(social.rs の形式)。
    pub key: String,
    /// 署名済みの投稿(ノードに置く中身)。
    pub bytes: Vec<u8>,
    /// 反応の通知を送る相手(アカウントの 16 進)。送れなかった相手だけが残る。
    pub targets: Vec<String>,
    /// 待ち行列に入れた時刻(通知の試し直しは `PENDING_NOTICE_SECS` まで)。
    pub at: u64,
    /// 既にノードに置けたか(残っているのは通知だけ)。
    pub placed: bool,
}

/// 送れなかった反応の通知を試し直す期間(相手の端末情報が見つからない・つながらない間)。
pub(crate) const PENDING_NOTICE_SECS: u64 = 3 * 86400;
/// どのノードにも置けない投稿を配り直す期間。
pub(crate) const PENDING_POST_SECS: u64 = 7 * 86400;

#[derive(Clone)]
pub struct ListMember {
    pub account_hex: String,
    pub name: String,
}

#[derive(Clone)]
pub struct UserList {
    pub id: String,
    pub name: String,
    pub members: Vec<ListMember>,
}

// ---------------------------------------------------------------------------
// Vault(AppData)の CBOR
// ---------------------------------------------------------------------------

fn enc_post(p: &CachedPost) -> Value {
    let mut m = vec![
        ("id", Value::text(p.id.clone())),
        ("a", Value::text(p.author_hex.clone())),
        ("d", Value::text(p.device_hex.clone())),
        ("body", Value::text(p.body.clone())),
        ("at", Value::Uint(p.at)),
        ("ca", Value::Uint(p.created_at)),
        ("k", Value::Uint(p.key_seq)),
        ("ds", Value::Uint(p.device_sequence)),
        ("r", texts(&p.refs)),
        ("cw", Value::text(p.cw.clone().unwrap_or_default())),
    ];
    if let Some(e) = poll_entry(p) {
        m.push(e);
    }
    Value::map(m)
}

/// 投稿の CBOR に入れる poll の項目。poll 不明(旧版の保存分)ならキー自体を出さない
/// (Null を書くと読み直しで「poll なし確定」に化けてしまう)。
fn poll_entry(p: &CachedPost) -> Option<(&'static str, Value)> {
    p.poll_known.then(|| {
        (
            "poll",
            p.poll.as_ref().map(poll_to_cbor).unwrap_or(Value::Null),
        )
    })
}

fn dec_post(p: &Value) -> Option<CachedPost> {
    let (id, a, body) = (p.get_text("id")?, p.get_text("a")?, p.get_text("body")?);
    hex_to_account(a)?;
    let at = p.get_uint("at").unwrap_or(0);
    let key_seq = p.get_uint("k").unwrap_or(0);
    let created_at = p.get_uint("ca").unwrap_or(at);
    Some(CachedPost {
        id: id.to_string(),
        author_hex: a.to_string(),
        device_hex: p.get_text("d").unwrap_or("").to_string(),
        body: body.to_string(),
        at,
        created_at,
        key_seq,
        device_sequence: p
            .get_uint("ds")
            .unwrap_or_else(|| key_seq.saturating_sub(1)),
        refs: ad_texts(p, "r"),
        cw: p
            .get_text("cw")
            .filter(|x| !x.is_empty())
            .map(|x| x.chars().take(crate::engine::MAX_MOD_CW_CHARS).collect()),
        poll: if p.get("poll").is_some() {
            p.get("poll").and_then(|x| poll_from_cbor(x, created_at))
        } else {
            None
        },
        // 以前の版が保存したキャッシュには poll のキーが無い。「poll 不明」と
        // 区別するため確定扱いしない(投票の対象確認で取り直す)。
        poll_known: p.get("poll").is_some(),
    })
}

fn enc_claim(c: &social::Claim) -> Value {
    match c {
        social::Claim::GroupInviter(g, a, vk) => Value::map(vec![
            ("t", Value::text("g")),
            ("g", Value::text(g.clone())),
            ("a", Value::text(a.clone())),
            ("v", Value::text(vk.clone())),
        ]),
        _ => {
            let (t, a, vk) = match c {
                social::Claim::Follow(a, vk) => ("f", a, vk),
                social::Claim::Unfollow(a, vk) => ("u", a, vk),
                social::Claim::Notice(a, vk) => ("n", a, vk),
                social::Claim::DmSender(a, vk) => ("d", a, vk),
                social::Claim::GroupInviter(..) => unreachable!(),
            };
            Value::map(vec![("t", Value::text(t)), ("a", Value::text(a.clone())), ("v", Value::text(vk.clone()))])
        }
    }
}

fn dec_claim(v: &Value) -> Option<social::Claim> {
    if v.get_text("t")? == "g" {
        let c = social::Claim::GroupInviter(
            v.get_text("g")?.to_string(),
            v.get_text("a")?.to_string(),
            v.get_text("v")?.to_string(),
        );
        return claim_in_bounds(&c).then_some(c);
    }
    let (a, vk) = (v.get_text("a")?.to_string(), v.get_text("v")?.to_string());
    let c = match v.get_text("t")? {
        "f" => social::Claim::Follow(a, vk),
        "u" => social::Claim::Unfollow(a, vk),
        "n" => social::Claim::Notice(a, vk),
        "d" => social::Claim::DmSender(a, vk),
        _ => return None,
    };
    claim_in_bounds(&c).then_some(c)
}

/// 相手由来の名乗りの長さの上限(検証鍵の 16 進は数 KB、名乗りはアカウント ID か投稿キー)。
fn claim_in_bounds(c: &social::Claim) -> bool {
    match c {
        social::Claim::Follow(a, vk)
        | social::Claim::Unfollow(a, vk)
        | social::Claim::Notice(a, vk)
        | social::Claim::DmSender(a, vk) => a.len() <= social::MAX_REF_LEN && vk.len() <= 8192,
        social::Claim::GroupInviter(g, a, vk) => {
            g.len() <= social::MAX_REF_LEN && a.len() <= social::MAX_REF_LEN && vk.len() <= 8192
        }
    }
}

/// 通知の送信端末の検証鍵(認証済み)。未信頼の通知の著者上限は
/// post key の名乗りではなくこちらで数える — 名乗りは攻撃者が自由に書ける
/// ため、名乗りで数えると 1 台の端末が多数の著者を名乗って未知通知の枠を
/// 全部占めたり、フォロー中の著者を名乗ってその著者の新しい端末からの
/// 本物の通知を追い出したりできる。
fn pending_notice_vk(c: &social::Claim) -> Option<String> {
    match c {
        social::Claim::Notice(_, vk) => Some(vk.clone()),
        _ => None,
    }
}

/// 待ち行列での信頼の根拠は送信端末の検証鍵。post key の名乗りは誰でも書けるため、
/// 「フォロー中の著者を名乗る」だけでは送信者がそのアカウントの端末とは言えない
/// (名乗りだけで枠を逃がす偽の通知を防ぐ)。フォロー中のアカウントの、手元で
/// 知っている端末鍵からの通知だけを信頼する。未知の端末(相手の新しい端末)からの
/// 本物の通知は未信頼扱いになるが、落とされるのではなく枠が小さいだけで、
/// 確かめる段階で端末リストを取り直して正当に処理される。
fn pending_notice_trusted(
    trusted: &HashSet<(String, String)>,
    c: &social::Claim,
) -> bool {
    let social::Claim::Notice(key, vk) = c else {
        return false;
    };
    let Some(k) = social::parse_post_key(key) else {
        return false;
    };
    trusted.contains(&(hex_encode(&k.author), vk.clone()))
}

fn drop_oldest_claim(d: &mut AppData, pred: impl Fn(&social::Claim) -> bool) {
    if let Some(pos) = d.pending_claims.iter().position(pred) {
        d.pending_claims.remove(pos);
    }
}

fn prune_pending_claims(d: &mut AppData) {
    // (フォロー中のアカウント, その端末の検証鍵) の組。送信端末の鍵でしか
    // 信頼を決めない(post key の名乗りは偽れる)。
    let trusted: HashSet<(String, String)> = d
        .contacts
        .iter()
        .filter(|c| c.follow)
        .flat_map(|c| {
            c.devices
                .iter()
                .map(|dv| (c.account_hex.clone(), dv.vk_hex.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    // フォロー外の同じ著者が保留を独り占めしないようにする。フォロー中の著者は
    // 連続した反応を保留できる(逆にフォロー外は1人あたり少数に限る)。
    loop {
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut over: Option<String> = None;
        for c in &d.pending_claims {
            let Some(vk) = pending_notice_vk(c) else {
                continue;
            };
            if pending_notice_trusted(&trusted, c) {
                continue;
            }
            let n = counts.entry(vk.clone()).or_insert(0);
            *n += 1;
            if *n > MAX_PENDING_NOTICES_PER_AUTHOR {
                over = Some(vk);
                break;
            }
        }
        let Some(vk) = over else { break };
        drop_oldest_claim(d, |c| {
            !pending_notice_trusted(&trusted, c)
                && pending_notice_vk(c).as_deref() == Some(vk.as_str())
        });
    }
    // フォロー外の保留は小さく区切る。シビルが未知の著者を増やしても、
    // フォロー中の著者とフォロー/DM/招待の保留は残る。
    while d
        .pending_claims
        .iter()
        .filter(|c| pending_notice_vk(c).is_some() && !pending_notice_trusted(&trusted, c))
        .count()
        > MAX_PENDING_UNKNOWN_NOTICES
    {
        drop_oldest_claim(d, |c| {
            pending_notice_vk(c).is_some() && !pending_notice_trusted(&trusted, c)
        });
    }
    // 反応通知とそれ以外が互いの枠を食い尽くさないようにする。片方が少ないときは
    // もう片方が空きを使える(予約分を越えた側の古いものから落とす)。
    while d.pending_claims.len() > MAX_PENDING_CLAIMS {
        let notices = d
            .pending_claims
            .iter()
            .filter(|c| pending_notice_vk(c).is_some())
            .count();
        let nonnotices = d.pending_claims.len() - notices;
        let nonnotice_cap = MAX_PENDING_CLAIMS.saturating_sub(PENDING_NOTICE_SOFT_CAP);
        // 予約を超えている側を落とす。合計が上限を超えている以上、必ずどちらかは
        // 予約を超えている(両方なら通知側から落とす)。
        let drop_notice = notices > PENDING_NOTICE_SOFT_CAP || nonnotices <= nonnotice_cap;
        if drop_notice {
            // 通知を落とすときは信頼できないもの(フォロー中の既知の端末と
            // 確かめられない送信元)から先に落とす。区別なしに古い順で落とすと、
            // フォロー外の洪水で信頼できる通知の方が先に追い出される。
            let has_untrusted = d
                .pending_claims
                .iter()
                .any(|c| pending_notice_vk(c).is_some() && !pending_notice_trusted(&trusted, c));
            if has_untrusted {
                drop_oldest_claim(d, |c| {
                    pending_notice_vk(c).is_some() && !pending_notice_trusted(&trusted, c)
                });
            } else {
                drop_oldest_claim(d, |c| pending_notice_vk(c).is_some());
            }
        } else {
            drop_oldest_claim(d, |c| pending_notice_vk(c).is_none());
        }
    }
}

/// 受け取った通知を待ち行列に入れる(重複は入れない。上限を超えたら古いものから捨てる)。
/// フォロー・解除は同じアカウントについて最後に届いたものだけを残す(フォロー → 解除 →
/// 再フォローが確かめる前に続いても、最後の状態になるように。古い方が試し直し中でも置き換える)。
pub(crate) fn queue_claims(d: &mut AppData, claims: Vec<social::Claim>) {
    for c in claims {
        if !claim_in_bounds(&c) {
            continue;
        }
        if matches!(&c, social::Claim::Notice(key, _) if social::parse_post_key(key).is_none()) {
            continue;
        }
        if let social::Claim::Follow(acc, vk) | social::Claim::Unfollow(acc, vk) = &c {
            // 同じ端末からのものだけを置き換える(確かめる前の名乗りなので、別の端末からの偽の
            // 解除で本物のフォローを押し出させない)。
            d.pending_claims.retain(|x| {
                !matches!(x, social::Claim::Follow(a, v) | social::Claim::Unfollow(a, v) if a == acc && v == vk)
            });
            d.pending_claims.push(c);
        } else if !d.pending_claims.contains(&c) {
            d.pending_claims.push(c);
        }
        prune_pending_claims(d);
    }
}

/// 確定した投稿を配布待ちとして記録する(上限を超えたら古いものから捨てる — 捨てた投稿も
/// 連鎖には確定しており、届いた範囲から読める)。
pub(crate) fn queue_pending_post(d: &mut AppData, p: PendingPost) {
    if p.bytes.len() > MAX_PENDING_POST_BYTES || d.pending_posts.iter().any(|x| x.key == p.key) {
        return;
    }
    d.pending_posts.push(p);
    if d.pending_posts.len() > MAX_PENDING_POSTS {
        let drop = d.pending_posts.len() - MAX_PENDING_POSTS;
        d.pending_posts.drain(..drop);
    }
}

/// 配布と通知が済んだ投稿を待ち行列から外して永続化する(アカウントが切り替わっていたら
/// 何もしない)。
pub(crate) fn finish_pending_posts(state: &AppState, gen: u64, keys: &[String]) {
    if keys.is_empty() {
        return;
    }
    let Ok(_persist) = state.persist_lock.lock() else { return };
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return;
    }
    let changed = with_app_data(state, |d| {
        let before = d.pending_posts.len();
        d.pending_posts.retain(|p| !keys.contains(&p.key));
        d.pending_posts.len() != before
    })
    .unwrap_or(false);
    if changed {
        let _ = crate::persist_vault_locked(state);
    }
}

/// 配布と通知を試した投稿の待ち行列を更新して永続化する: 通知を送れなかった相手
/// (`failed`)が残っていれば、置けた印をつけてその相手だけを残す(配り直しが間隔を空けて
/// 知らせ直す)。すべて送れたか、試し直しの期間を過ぎたら外す。アカウントが切り替わって
/// いたら何もしない。
pub(crate) fn settle_pending_post(state: &AppState, gen: u64, key: &str, failed: &[AccountId]) {
    let Ok(_persist) = state.persist_lock.lock() else { return };
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return;
    }
    let now = now();
    let changed = with_app_data(state, |d| {
        let Some(i) = d.pending_posts.iter().position(|p| p.key == key) else {
            return false;
        };
        if failed.is_empty() || now.saturating_sub(d.pending_posts[i].at) >= PENDING_NOTICE_SECS {
            d.pending_posts.remove(i);
        } else {
            let p = &mut d.pending_posts[i];
            p.placed = true;
            p.targets = failed.iter().map(|a| hex_encode(a)).collect();
        }
        true
    })
    .unwrap_or(false);
    if changed {
        let _ = crate::persist_vault_locked(state);
    }
}

/// 待ち行列に残っている投稿の通知先に `targets` を足して永続化する(置けたら配り直しが
/// 知らせる)。その投稿が待ち行列に無ければ false(呼び出し側がすぐ知らせる)。呼び出し側は
/// その投稿の配布中の印(`social::begin_in_flight`)を持っていること。
pub(crate) fn add_pending_targets(state: &AppState, gen: u64, key: &str, targets: &[AccountId]) -> bool {
    let Ok(_persist) = state.persist_lock.lock() else { return false };
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return false;
    }
    let found = with_app_data(state, |d| {
        let Some(p) = d.pending_posts.iter_mut().find(|p| p.key == key) else {
            return false;
        };
        for t in targets {
            let h = hex_encode(t);
            if !p.targets.contains(&h) {
                p.targets.push(h);
            }
        }
        true
    })
    .unwrap_or(false);
    found && crate::persist_vault_locked(state).is_ok()
}

/// 同期した自分の投稿(別の端末のものも)の削除を、手元の削除の記録に入れる。タイムラインの
/// キャッシュから押し出された後も、投稿を書いた端末が期限延長で元の投稿を置き直さないように。
/// 記録が増えたら true。
pub(crate) fn record_own_deletions(d: &mut AppData, self_hex: &str, posts: &[CachedPost]) -> bool {
    let refs: Vec<String> = posts
        .iter()
        .filter(|p| p.author_hex == self_hex)
        .flat_map(|p| {
            p.refs
                .iter()
                .filter_map(|r| r.strip_prefix(social::REF_DELETE))
                .map(str::to_string)
        })
        .collect();
    record_own_delete_refs(d, self_hex, &refs)
}

/// 削除の投稿の `dl:` 参照から、自分の削除として記録する。
pub(crate) fn record_own_delete_refs(d: &mut AppData, self_hex: &str, refs: &[String]) -> bool {
    let mut changed = false;
    for t in refs {
        if t.split('.').next() == Some(self_hex)
            && social::parse_post_key(t).is_some()
            && !d.deleted_posts.iter().any(|x| x == t)
        {
            d.deleted_posts.push(t.to_string());
            changed = true;
        }
    }
    if d.deleted_posts.len() > MAX_DELETED {
        let drop = d.deleted_posts.len() - MAX_DELETED;
        d.deleted_posts.drain(..drop);
    }
    changed |= social::purge_deleted_vote_ops(d);
    changed
}

pub(crate) fn encode(d: &AppData) -> Vec<(&'static str, Value)> {
    vec![
        ("dlp", texts(&d.deleted_posts)),
        (
            "flw",
            Value::Array(
                d.followers
                    .iter()
                    .map(|f| {
                        Value::map(vec![
                            ("a", Value::text(f.account_hex.clone())),
                            ("n", Value::text(f.name.clone())),
                            ("at", Value::Uint(f.at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("inb", Value::Array(d.inbound.iter().map(enc_post).collect())),
        ("idl", texts(&d.inbound_deleted)),
        ("pcl", Value::Array(d.pending_claims.iter().map(enc_claim).collect())),
        (
            "ppo",
            Value::Array(
                d.pending_posts
                    .iter()
                    .map(|p| {
                        Value::map(vec![
                            ("k", Value::text(p.key.clone())),
                            ("b", Value::Bytes(p.bytes.clone())),
                            ("t", texts(&p.targets)),
                            ("at", Value::Uint(p.at)),
                            ("pl", Value::Bool(p.placed)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("pin", Value::text(d.pinned_post.clone())),
        ("phd", Value::text(d.profile_header.clone())),
        ("pxv", Value::Uint(d.profile_ext_version)),
        ("pxd", Value::Uint(d.profile_ext_dirty as u64)),
        ("mtw", texts(&d.muted_words)),
        ("mta", texts(&d.muted_accounts)),
        ("mthr", texts(&d.muted_threads)),
        (
            "dmdis",
            Value::Array(
                d.dm_disappear_secs
                    .iter()
                    .map(|(k, ttl, set_at)| {
                        Value::map(vec![
                            ("a", Value::text(k.clone())),
                            ("t", Value::Uint(*ttl)),
                            ("s", Value::Uint(*set_at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "grdis",
            Value::Array(
                d.group_disappear_secs
                    .iter()
                    .filter(|(_, ttl, _)| *ttl > 0)
                    .map(|(k, ttl, set_at)| {
                        Value::map(vec![
                            ("g", Value::text(k.clone())),
                            ("t", Value::Uint(*ttl)),
                            ("s", Value::Uint(*set_at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "lst",
            Value::Array(
                d.lists
                    .iter()
                    .map(|l| {
                        Value::map(vec![
                            ("id", Value::text(l.id.clone())),
                            ("n", Value::text(l.name.clone())),
                            (
                                "m",
                                Value::Array(
                                    l.members
                                        .iter()
                                        .map(|m| {
                                            Value::map(vec![
                                                ("a", Value::text(m.account_hex.clone())),
                                                ("n", Value::text(m.name.clone())),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]
}

pub(crate) fn decode(v: &Value, out: &mut AppData) {
    out.deleted_posts = ad_texts(v, "dlp");
    // 削除の対象の同一性(有界。著者一致のものだけが入る)。
    out.inbound_deleted = ad_texts(v, "idl");
    out.inbound_deleted.truncate(crate::engine::social::MAX_INBOUND_DELETED);
    out.deleted_posts.retain(|k| social::parse_post_key(k).is_some());
    out.deleted_posts.truncate(MAX_DELETED);
    if let Some(Value::Array(items)) = v.get("flw") {
        for f in items.iter().take(MAX_FOLLOWERS) {
            let Some(a) = f.get_text("a").filter(|a| hex_to_account(a).is_some()) else {
                continue;
            };
            let name: String = f.get_text("n").unwrap_or("").chars().take(MAX_PROFILE_CHARS).collect();
            out.followers.push(Follower {
                account_hex: a.to_string(),
                name,
                at: f.get_uint("at").unwrap_or(0),
            });
        }
    }
    if let Some(Value::Array(items)) = v.get("inb") {
        out.inbound = items.iter().take(social::MAX_INBOUND).filter_map(dec_post).collect();
    }
    if let Some(Value::Array(items)) = v.get("pcl") {
        out.pending_claims = items.iter().take(MAX_PENDING_CLAIMS).filter_map(dec_claim).collect();
    }
    if let Some(Value::Array(items)) = v.get("ppo") {
        for p in items.iter().take(MAX_PENDING_POSTS) {
            let (Some(key), Some(Value::Bytes(bytes))) = (p.get_text("k"), p.get("b")) else {
                continue;
            };
            if social::parse_post_key(key).is_none() || bytes.len() > MAX_PENDING_POST_BYTES {
                continue;
            }
            let mut targets = ad_texts(p, "t");
            targets.retain(|h| hex_to_account(h).is_some());
            targets.truncate(social::MAX_MENTIONS + 2);
            out.pending_posts.push(PendingPost {
                key: key.to_string(),
                bytes: bytes.clone(),
                targets,
                at: p.get_uint("at").unwrap_or_else(now),
                placed: matches!(p.get("pl"), Some(Value::Bool(true))),
            });
        }
    }
    out.pinned_post = v.get_text("pin").unwrap_or("").to_string();
    if !out.pinned_post.is_empty() && social::parse_post_key(&out.pinned_post).is_none() {
        out.pinned_post.clear();
    }
    out.profile_header = v.get_text("phd").unwrap_or("").to_string();
    if !out.profile_header.is_empty() && !media::is_image_ref(&out.profile_header) {
        out.profile_header.clear();
    }
    out.profile_ext_version = v.get_uint("pxv").unwrap_or(0);
    out.profile_ext_dirty = v.get_uint("pxd").unwrap_or(0) != 0;
    // 旧版(0.2.5/6 の既定オフ時代)の Vault は、公開設定が新既定のオンへ移ったことを
    // まだノードへ反映していない場合がある(プロフィール拡張に一覧が無いままになる)。
    // 新キー pf2g/pf2r が無ければ一度だけ再公開の対象にする。
    if v.get_uint("pf2g").is_none() || v.get_uint("pf2r").is_none() {
        out.profile_ext_dirty = true;
    }
    out.muted_words = ad_texts(v, "mtw");
    out.muted_words.retain(|w| !w.trim().is_empty() && w.chars().count() <= MAX_MUTED_WORD_CHARS);
    out.muted_words.truncate(MAX_MUTED_WORDS);
    out.muted_accounts = ad_texts(v, "mta");
    out.muted_accounts.retain(|a| hex_to_account(a).is_some());
    out.muted_accounts.truncate(MAX_MUTED_ACCOUNTS);
    out.muted_threads = ad_texts(v, "mthr");
    out.muted_threads
        .retain(|k| social::parse_post_key(k).is_some());
    out.muted_threads.truncate(MAX_MUTED_THREADS);
    if let Some(Value::Array(items)) = v.get("dmdis") {
        for x in items.iter().take(MAX_DISAPPEAR_RULES) {
            if let (Some(a), Some(ttl)) = (
                x.get_text("a").filter(|a| hex_to_account(a).is_some()),
                x.get_uint("t").and_then(allowed_disappear_ttl),
            ) {
                // 設定時刻の無い旧形式は 1(どの明示的な設定よりも古い)として移行する。
                let set_at = x.get_uint("s").unwrap_or(1);
                out.dm_disappear_secs.push((a.to_ascii_lowercase(), ttl, set_at));
            }
        }
    }
    if let Some(Value::Array(items)) = v.get("grdis") {
        for x in items.iter().take(MAX_DISAPPEAR_RULES) {
            if let (Some(g), Some(ttl)) = (
                x.get_text("g").filter(|g| hex_to_32(g).is_some()),
                x.get_uint("t").and_then(allowed_disappear_ttl),
            ) {
                if ttl > 0 {
                    // 設定時刻の無い旧形式は 0(設定時刻より前の履歴はメッセージ時刻基準のまま)。
                    let set_at = x.get_uint("s").unwrap_or(0);
                    out.group_disappear_secs.push((g.to_ascii_lowercase(), ttl, set_at));
                }
            }
        }
    }
    if let Some(Value::Array(items)) = v.get("lst") {
        for l in items.iter().take(MAX_LISTS) {
            let (Some(id), Some(name)) = (l.get_text("id"), l.get_text("n")) else {
                continue;
            };
            let mut members = Vec::new();
            if let Some(Value::Array(ms)) = l.get("m") {
                for m in ms.iter().take(MAX_LIST_MEMBERS) {
                    let Some(a) = m.get_text("a").filter(|a| hex_to_account(a).is_some()) else {
                        continue;
                    };
                    let n: String = m.get_text("n").unwrap_or("").chars().take(MAX_PROFILE_CHARS).collect();
                    members.push(ListMember {
                        account_hex: a.to_string(),
                        name: n,
                    });
                }
            }
            out.lists.push(UserList {
                id: id.to_string(),
                name: name.chars().take(MAX_LIST_NAME_CHARS).collect(),
                members,
            });
        }
    }
}

// ---------------------------------------------------------------------------
// 表示名の一時記憶(連絡先でない相手。プロセス内だけ)
// ---------------------------------------------------------------------------

/// 表示名の記憶は見ているアカウント(viewer)ごとに分ける。実アプリでは同時に
/// 1 アカウントだけなので製品の挙動は変わらないが、テストで複数の AppState が
/// 並行して動いても、一方のアカウント切り替えが他方の記憶を消さない。
/// 値そのものはルート鍵で検証したプロフィールの表示名・アバターで、ブロックや
/// ミュートを反映した viewer 依存の加工物ではない。
type NameCache = Mutex<HashMap<(String, String), (String, String)>>;

fn name_cache() -> &'static NameCache {
    static CACHE: OnceLock<NameCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn identity_key(viewer_hex: &str, hex: &str) -> (String, String) {
    (viewer_hex.to_string(), hex.to_string())
}

/// 連絡先でない相手の表示名とアバター(ルート鍵で検証したプロフィールから)。
pub(crate) fn cached_identity(viewer_hex: &str, hex: &str) -> Option<(String, String)> {
    name_cache()
        .lock()
        .ok()?
        .get(&identity_key(viewer_hex, hex))
        .cloned()
}

/// アカウントの切り替えで、そのアカウントの一時記憶を捨てる(前のアカウントで見た
/// 相手の名前を次のアカウントの画面に出さない)。viewer ごとに分かれているため、
/// 他のアカウントの記憶は消さない。フォロワー・リストのメンバーの名前はアカウントの
/// データから引く(`account_known_name`)。
pub(crate) fn forget_identities(viewer_hex: &str) {
    if let Ok(mut c) = name_cache().lock() {
        c.retain(|(viewer, _), _| viewer != viewer_hex);
    }
    if let Ok(mut m) = miss_cache().lock() {
        m.retain(|(viewer, _), _| viewer != viewer_hex);
    }
}

/// このアカウントが覚えている相手の名前(フォロワー・リストのメンバー)。
pub(crate) fn account_known_name(d: &AppData, hex: &str) -> Option<String> {
    d.followers
        .iter()
        .find(|f| f.account_hex == hex && !f.name.is_empty())
        .map(|f| f.name.clone())
        .or_else(|| {
            d.lists
                .iter()
                .flat_map(|l| l.members.iter())
                .find(|m| m.account_hex == hex && !m.name.is_empty())
                .map(|m| m.name.clone())
        })
}

/// 名前を取れなかった相手を問い合わせ直すまでの秒数(「みんなの投稿」を開くたびに
/// プロフィールの無い投稿者へ問い合わせ続けないように)。
const NAME_MISS_TTL_SECS: u64 = 600;

type MissCache = Mutex<HashMap<(String, String), u64>>;

fn miss_cache() -> &'static MissCache {
    static CACHE: OnceLock<MissCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 名前をノードに問い合わせるべきか(記憶に無く、最近取れなかった相手でもない)。
pub(crate) fn needs_name_lookup(viewer_hex: &str, hex: &str) -> bool {
    if cached_identity(viewer_hex, hex).is_some_and(|(n, _)| !n.is_empty()) {
        return false;
    }
    let now = now();
    miss_cache()
        .lock()
        .map(|m| {
            m.get(&identity_key(viewer_hex, hex))
                .is_none_or(|at| now.saturating_sub(*at) >= NAME_MISS_TTL_SECS)
        })
        .unwrap_or(true)
}

/// 名前を取れなかった(プロフィールが無い・つながらない)ことを記録する。
pub(crate) fn remember_name_miss(viewer_hex: &str, hex: &str) {
    if let Ok(mut m) = miss_cache().lock() {
        let now = now();
        let key = identity_key(viewer_hex, hex);
        let viewer_entries = m.keys().filter(|(viewer, _)| viewer == viewer_hex).count();
        if viewer_entries >= MAX_NAME_CACHE && !m.contains_key(&key) {
            // まずこの viewer の期限切れだけを捨て、それでも満杯ならこの viewer の分だけを
            // 空ける(他の viewer の記憶を巻き込まない)。
            m.retain(|(viewer, _), at| {
                viewer != viewer_hex || now.saturating_sub(*at) < NAME_MISS_TTL_SECS
            });
            if m.keys().filter(|(viewer, _)| viewer == viewer_hex).count() >= MAX_NAME_CACHE {
                m.retain(|(viewer, _), _| viewer != viewer_hex);
            }
        }
        m.insert(key, now);
    }
}

pub(crate) fn remember_identity(viewer_hex: &str, hex: &str, name: &str, avatar: &str) {
    if name.is_empty() {
        return;
    }
    if let Ok(mut c) = name_cache().lock() {
        let key = identity_key(viewer_hex, hex);
        // 既に分かっているアバターは、名前だけの記録で消さない。
        let avatar = if avatar.is_empty() {
            c.get(&key).map(|(_, a)| a.clone()).unwrap_or_default()
        } else {
            avatar.to_string()
        };
        let viewer_entries = c.keys().filter(|(viewer, _)| viewer == viewer_hex).count();
        if viewer_entries >= MAX_NAME_CACHE && !c.contains_key(&key) {
            c.retain(|(viewer, _), _| viewer != viewer_hex);
        }
        c.insert(key, (name.chars().take(MAX_PROFILE_CHARS).collect(), avatar));
    }
}

// ---------------------------------------------------------------------------
// ミュート
// ---------------------------------------------------------------------------

const MAX_MUTED_THREADS: usize = 256;
const MAX_DISAPPEAR_RULES: usize = 256;

/// 消えるメッセージの許可値(秒): 0(オフ) / 24時間 / 7日 / 30日。
pub(crate) fn allowed_disappear_ttl(secs: u64) -> Option<u64> {
    match secs {
        0 | 86_400 | 604_800 | 2_592_000 => Some(secs),
        _ => None,
    }
}

/// 消えるメッセージの期限計算の基準時刻。タイマー設定より前のメッセージは
/// 設定時刻から数え、設定後のメッセージは送信(受信)時刻から数える。
/// 以前はすべてメッセージ時刻(at)基準だったため、タイマーをオンにすると
/// 過去の履歴が設定直後に遡って消えていた。
fn disappear_base(at: u64, set_at: u64) -> u64 {
    at.max(set_at)
}

pub(crate) fn is_dm_expired(d: &AppData, peer_hex: &str, at: u64, now_ts: u64) -> bool {
    let Some((ttl, set_at)) = d
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| p == peer_hex)
        .map(|(_, t, s)| (*t, *s))
        .filter(|&(t, _)| t > 0)
    else {
        return false;
    };
    now_ts.saturating_sub(disappear_base(at, set_at)) >= ttl
}

pub(crate) fn is_group_msg_expired(d: &AppData, group_hex: &str, at: u64, now_ts: u64) -> bool {
    let Some((ttl, set_at)) = d
        .group_disappear_secs
        .iter()
        .find(|(g, ..)| g == group_hex)
        .map(|(_, t, s)| (*t, *s))
        .filter(|&(t, _)| t > 0)
    else {
        return false;
    };
    now_ts.saturating_sub(disappear_base(at, set_at)) >= ttl
}

/// 期限切れの DM/グループメッセージ・通知を消し、Vault へ保存が済むまで
/// `expired_purge_dirty` を立てる。すべての消去経路はこの関数を通すこと
/// (低レベルの `purge_expired_messages_raw` を直接呼ぶと非 poll 経路で dirty が
/// 立たず、保存失敗時に再起動で古いメッセージが復活する)。
pub(crate) fn purge_expired_messages(d: &mut AppData, now_ts: u64) -> bool {
    let purged = purge_expired_messages_raw(d, now_ts);
    if purged {
        d.expired_purge_dirty = true;
    }
    purged
}

fn purge_expired_messages_raw(d: &mut AppData, now_ts: u64) -> bool {
    let before_dm = d.messages.len();
    if !d.dm_disappear_secs.is_empty() {
        let rules = d.dm_disappear_secs.clone();
        d.messages.retain(|m| {
            let (ttl, set_at) = rules
                .iter()
                .find(|(p, ..)| *p == m.peer_hex)
                .map(|(_, t, s)| (*t, *s))
                .unwrap_or((0, 0));
            ttl == 0 || now_ts.saturating_sub(disappear_base(m.at, set_at)) < ttl
        });
    }
    let before_gr = d.group_messages.len();
    if !d.group_disappear_secs.is_empty() {
        let rules = d.group_disappear_secs.clone();
        d.group_messages.retain(|m| {
            let (ttl, set_at) = rules
                .iter()
                .find(|(g, ..)| *g == m.group_hex)
                .map(|(_, t, s)| (*t, *s))
                .unwrap_or((0, 0));
            ttl == 0 || now_ts.saturating_sub(disappear_base(m.at, set_at)) < ttl
        });
    }
    // 通知の抜粋(先頭 40 文字)も同じ期限で消す — 本文は消えたのに通知に残っていては
    // 消去の保証が破れる。通知の event_at には対応する発言の at を入れる
    // (遅れて届いたメッセージでも本文と同じ時刻で期限切れにする)。旧データは
    // event_at が無いので受信時刻 at にフォールバックする。
    let before_notif = d.notifications.len();
    if !d.dm_disappear_secs.is_empty() || !d.group_disappear_secs.is_empty() {
        let dm_rules = d.dm_disappear_secs.clone();
        let gr_rules = d.group_disappear_secs.clone();
        d.notifications.retain(|n| {
            let occurred_at = if n.event_at > 0 { n.event_at } else { n.at };
            if n.kind == "dm" {
                let peer = n.id.strip_prefix("dm:").unwrap_or("");
                let (ttl, set_at) = dm_rules
                    .iter()
                    .find(|(p, ..)| *p == peer)
                    .map(|(_, t, s)| (*t, *s))
                    .unwrap_or((0, 0));
                return ttl == 0 || now_ts.saturating_sub(disappear_base(occurred_at, set_at)) < ttl;
            }
            if n.kind == "group_message" {
                let group = n.id.strip_prefix("gmsg:").unwrap_or("");
                let (ttl, set_at) = gr_rules
                    .iter()
                    .find(|(g, ..)| *g == group)
                    .map(|(_, t, s)| (*t, *s))
                    .unwrap_or((0, 0));
                return ttl == 0 || now_ts.saturating_sub(disappear_base(occurred_at, set_at)) < ttl;
            }
            true
        });
    }
    if d.notifications.len() != before_notif {
        social::bump_notif_rev(d);
    }
    d.messages.len() != before_dm
        || d.group_messages.len() != before_gr
        || d.notifications.len() != before_notif
}

/// 期限切れで AppData の通知一覧から消えた DM/グループ通知を、まだ表示前の
/// OS 通知待ち行列からも除去する。
pub(crate) fn prune_os_notifications(state: &AppState) {
    let live: Vec<(String, u64, String)> = match state.app_data.lock() {
        Ok(d) => d
            .notifications
            .iter()
            .map(|n| (n.id.clone(), n.at, n.text.clone()))
            .collect(),
        Err(_) => return,
    };
    if let Ok(mut queue) = state.os_notifs.lock() {
        queue.retain(|n| {
            !matches!(n.kind.as_str(), "dm" | "group_message")
                || live
                    .iter()
                    .any(|(id, at, text)| *id == n.id && *at == n.at && *text == n.text)
        });
    }
}

pub(crate) fn purge_expired_messages_and_persist(state: &AppState, gen: u64) -> bool {
    let now_ts = now();
    let Ok(_persist) = state.persist_lock.lock() else {
        return false;
    };
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return false;
    }
    let (purged_now, dirty) = match with_app_data(state, |d| {
        // 保存に成功するまで dirty のままにする。メモリからだけ消して
        // 永続化に失敗すると、次の poll では期限切れが既に無く purged=false
        // になり、再起動で古いメッセージが戻る。
        let purged = purge_expired_messages(d, now_ts);
        (purged, d.expired_purge_dirty)
    }) {
        Ok(v) => v,
        Err(_) => return false,
    };
    if !dirty {
        return false;
    }
    if purged_now {
        // 表示前の OS 通知待ち行列からも期限切れの抜粋を即座に外す。
        prune_os_notifications(state);
    }
    if crate::persist_vault_locked(state).is_err() {
        // 失敗しても dirty を残し、次の poll で保存をやり直す。
        // 成功したと報告しない(未永続の消去を完了扱いにしない)。
        return false;
    }
    // 保存が済んでから dirty を下ろす。ここで失敗する余地はない(同じ
    // persist_lock 下の app_data 更新のみ)が、下ろせなければ再試行しても害はない。
    let cleared = with_app_data(state, |d| {
        d.expired_purge_dirty = false;
    })
    .is_ok();
    debug_assert!(cleared, "expired_purge_dirty should be cleared");
    prune_os_notifications(state);
    true
}

#[tauri::command(async)]
pub fn get_dm_disappear(peer: String, state: tauri::State<AppState>) -> u64 {
    let hex = peer.trim().to_ascii_lowercase();
    state
        .app_data
        .lock()
        .ok()
        .and_then(|d| {
            d.dm_disappear_secs
                .iter()
                .find(|(p, ..)| *p == hex)
                .map(|(_, t, _)| *t)
        })
        .unwrap_or(0)
}

#[tauri::command(async)]
pub fn set_dm_disappear(
    peer: String,
    ttl_secs: u64,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let (hex, ttl, now_ts, gen) = set_dm_disappear_local(&state, &peer, ttl_secs)?;
    prune_os_notifications(&state);
    // 制御メッセージの送信は相手の端末発見を伴うネットワーク往復なので裏に回す。
    // 設定トグルの応答を Tor の接続待ちで遅らせない。失敗しても設定自体は
    // 効く — 次の DM や既読通知に同じヒントが乗る。
    crate::platform::spawn("kamelio-disappear-hint", move || {
        use tauri::Manager;
        let state = app.state::<AppState>();
        send_disappear_hint_control(&state, gen, &hex, ttl, now_ts);
    });
    Ok(())
}

#[cfg(test)]
// web クレートのテストでは e2e_tests を含まないので使われない(engine.rs と同じ扱い)。
#[cfg_attr(kamelio_web, allow(dead_code))]
pub(crate) fn set_dm_disappear_core(
    state: &AppState,
    peer: &str,
    ttl_secs: u64,
) -> Result<(), String> {
    // テスト用の同期版: ローカル更新と制御メッセージ送信を続けて行う。
    let (hex, ttl, now_ts, gen) = set_dm_disappear_local(state, peer, ttl_secs)?;
    prune_os_notifications(state);
    send_disappear_hint_control(state, gen, &hex, ttl, now_ts);
    Ok(())
}

/// ローカルの設定更新だけを行い、(相手の 16 進, 秒, 設定時刻, 世代)を返す。
fn set_dm_disappear_local(
    state: &AppState,
    peer: &str,
    ttl_secs: u64,
) -> Result<(String, u64, u64, u64), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let hex = peer.trim().to_ascii_lowercase();
    hex_to_account(&hex).ok_or("invalid account id")?;
    let ttl = allowed_disappear_ttl(ttl_secs).ok_or("invalid ttl")?;
    let now_ts = now();
    let mut set_at = now_ts;
    update_for(state, gen, |d| {
        // 設定時刻は必ず現在の項目より進める。端末の時計が逆行(VM のスナップショット
        // 復元・NTP 補正)しても、明示した変更がタイムスタンプ比較で負けて相手に
        // 伝わらない事態を防ぐ。進んだ分だけ一時的に未来へ張り付くが、相手側では
        // 受信時刻で頭打ちされ、実時間が追いつけば解消する。
        if let Some((.., cur_set_at)) = d.dm_disappear_secs.iter().find(|(p, ..)| *p == hex) {
            set_at = now_ts.max(cur_set_at.saturating_add(1));
        }
        d.dm_disappear_secs.retain(|(p, ..)| *p != hex);
        if d.dm_disappear_secs.len() >= MAX_DISAPPEAR_RULES {
            d.dm_disappear_secs.remove(0);
        }
        // オフでも項目は残す — 消すと「オフ」が相手(と自分の他端末)に伝わらず、
        // 相手側の古い設定が生き続ける。
        d.dm_disappear_secs.push((hex.clone(), ttl, set_at));
        purge_expired_messages(d, now_ts);
    })?;
    Ok((hex, ttl, set_at, gen))
}

/// 変更を相手にメタだけのメッセージで知らせる(本文のやり取りが無くても
/// タイマーが収束する)。失敗しても設定自体は効く — 次の DM や既読通知に乗る。
/// 世代は設定を書いた主体のものを引き受ける — 裏に回した送信がアカウントの
/// 切り替えをまたぐと別の主体の操作として出るため、ずれていたら送らない
/// (send_app_meta_impl が世代不一致で止める)。
fn send_disappear_hint_control(state: &AppState, gen: u64, hex: &str, ttl: u64, set_at: u64) {
    if let (Some(account), Ok(self_hex)) = (
        hex_to_account(hex),
        with_client(state, |c| Ok(hex_encode(&c.account().account_id()))),
    ) {
        // 自分の別端末へも写しを送る — 相手の活動(エコー)を待たずに
        // 自分の端末間で収束させ、古いルールでの消去が残らないようにする。
        let _ = social::send_app_meta_impl(
            state,
            gen,
            &account,
            social::AppMeta {
                sacct: Some(self_hex),
                disappear_ttl: Some(ttl),
                disappear_set_at: Some(set_at),
                ..Default::default()
            },
            Some(social::AppMeta {
                sync_peer: Some(hex.to_string()),
                disappear_ttl: Some(ttl),
                disappear_set_at: Some(set_at),
                ..Default::default()
            }),
            SendPolicy::Normal,
            || {},
        );
    }
}

/// 送信する DM のメタ情報に載せるタイマーのヒント(秒, 設定時刻)。
/// その会話に設定が無ければ無し(未設定のまま相手の設定だけを受け入れる)。
pub(crate) fn disappear_hint_for(d: &AppData, peer_hex: &str) -> Option<(u64, u64)> {
    let key = peer_hex.to_ascii_lowercase();
    d.dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == key)
        .map(|(_, t, s)| (*t, *s))
}

/// 届いた DM のメタ情報のヒントを採用するか判定して適用する。
/// 競合は設定時刻の新しい方が勝つ。同時刻のタイは短い方に倒し(消える方向が
/// フェイルセーフ。倒さないと両側が同じ秒に変えたとき永久に発散する)、
/// 値も同じなら変えない(揺れを防ぐ)。
/// 設定時刻は未来に固定されないよう受信時刻で頭打ちにする(遠未来で pinning されて
/// 自分の変更が永久に効かなくなるのを防ぐ)。採用したときだけ true。
pub(crate) fn adopt_dm_disappear_hint(
    d: &mut AppData,
    peer_hex: &str,
    ttl: u64,
    set_at: u64,
    now_ts: u64,
) -> bool {
    let Some(ttl) = allowed_disappear_ttl(ttl) else {
        return false;
    };
    // 格納は小文字に正規化 — ワイヤ由来の入力(sync_peer 等)が大文字だと
    // 小文字で読む側と一致せず、重複項目や見えない設定の不整合になる。
    let peer_hex = peer_hex.to_ascii_lowercase();
    let set_at = set_at.min(now_ts);
    let cur = d
        .dm_disappear_secs
        .iter()
        .find(|(p, ..)| *p == peer_hex)
        .map(|(_, t, s)| (*t, *s));
    if let Some((cur_ttl, cur_set_at)) = cur {
        if cur_set_at > set_at {
            return false;
        }
        // 同時刻のタイは短い方(より消える方向=フェイルセーフ)に倒して収束させる。
        // 倒さないと、両側が同じ秒に変えたとき互いに拒否して永久に発散する。
        // オフ(0)は無限大として比較し、値が同じなら変えない(揺れを防ぐ)。
        let eff = |t: u64| if t == 0 { u64::MAX } else { t };
        if cur_set_at == set_at && eff(ttl) >= eff(cur_ttl) {
            return false;
        }
    }
    // 消える対象が増えるのは値が変わった(または新規の)採用で秒数が 1 以上のときだけ。
    // 同じ値のまま設定時刻だけが進む再採用では新たに期限切れになるものは無く、
    // ヒントを連打する相手への履歴スキャン連打をここで断つ(周期の消去は別途ある)。
    let value_changed = cur.map(|(ct, _)| ct) != Some(ttl);
    d.dm_disappear_secs.retain(|(p, ..)| *p != peer_hex);
    if d.dm_disappear_secs.len() >= MAX_DISAPPEAR_RULES {
        d.dm_disappear_secs.remove(0);
    }
    d.dm_disappear_secs.push((peer_hex, ttl, set_at));
    if ttl > 0 && value_changed {
        purge_expired_messages(d, now_ts);
    }
    true
}

#[tauri::command(async)]
pub fn get_group_disappear(group_hex: String, state: tauri::State<AppState>) -> u64 {
    let hex = group_hex.trim().to_ascii_lowercase();
    state
        .app_data
        .lock()
        .ok()
        .and_then(|d| {
            d.group_disappear_secs
                .iter()
                .find(|(g, ..)| *g == hex)
                .map(|(_, t, _)| *t)
        })
        .unwrap_or(0)
}

#[tauri::command(async)]
pub fn set_group_disappear(
    group_hex: String,
    ttl_secs: u64,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let hex = group_hex.trim().to_ascii_lowercase();
    hex_to_32(&hex).ok_or("invalid group id")?;
    let ttl = allowed_disappear_ttl(ttl_secs).ok_or("invalid ttl")?;
    let now_ts = now();
    update_for(&state, gen, |d| {
        d.group_disappear_secs.retain(|(g, ..)| *g != hex);
        if ttl > 0 {
            if d.group_disappear_secs.len() >= MAX_DISAPPEAR_RULES {
                d.group_disappear_secs.remove(0);
            }
            // 設定時刻から数える(設定より前のメッセージも設定から指定時間で消える)。
            d.group_disappear_secs.push((hex.clone(), ttl, now_ts));
        }
        purge_expired_messages(d, now_ts);
    })?;
    prune_os_notifications(&state);
    Ok(())
}

/// ミュートしたスレッドに属する投稿か。
/// ミュートのキー集合に含まれるか。連番の違うミラー(同一性は同じ)にも効かせるため、
/// 同一性キー("<author>.<device>.<post_id>")に正規化して比べる。
pub(crate) fn muted_thread_contains(d: &AppData, key: &str) -> bool {
    let id = social::identity_of_post_key(key);
    d.muted_threads
        .iter()
        .any(|k| social::identity_of_post_key(k) == id)
}

/// 返信連鎖のホップ数の上限。循環した参照(作為的な投稿)で無限に遡らないため。
const MAX_THREAD_MUTE_ANCESTOR_HOPS: usize = 16;

/// スレッドミュートの判定。投稿そのものだけでなく返信連鎖の祖先にミュート対象が
/// いればミュートする — ミュートはスレッド全体に効くのが利用者の期待で、直接の親
/// だけだと孫返信以降がタイムラインに素通りする。祖先は手元の恒久的な corpus
/// (timeline + inbound)から引く。引けない投稿(未取得の外国の投稿)で探索は打ち切る
/// (ベストエフォート — 届いている分だけで構造を復元する分散設計の限界)。
pub(crate) fn is_thread_muted(d: &AppData, p: &CachedPost) -> bool {
    if d.muted_threads.is_empty() {
        return false;
    }
    if muted_thread_contains(d, &social::cached_key(p)) {
        return true;
    }
    let mut cur = social::ref_target(&p.refs, social::REF_REPLY).map(str::to_string);
    let mut hops = 0;
    while let Some(key) = cur {
        if muted_thread_contains(d, &key) {
            return true;
        }
        hops += 1;
        if hops >= MAX_THREAD_MUTE_ANCESTOR_HOPS {
            break;
        }
        let parent_id = social::identity_of_post_key(&key);
        let parent = d
            .timeline
            .iter()
            .chain(d.inbound.iter())
            .find(|q| social::cached_identity(q) == parent_id);
        match parent {
            Some(q) => {
                cur = social::ref_target(&q.refs, social::REF_REPLY).map(str::to_string);
            }
            None => break,
        }
    }
    false
}

/// ミュートしたスレッド・アカウントの投稿か、ミュートした語句を含む投稿か(自分の投稿はアカウント/語句ミュートからは除く)。
pub(crate) fn is_muted(d: &AppData, p: &CachedPost, self_hex: &str) -> bool {
    if is_thread_muted(d, p) {
        return true;
    }
    if p.author_hex == self_hex {
        return false;
    }
    if d.muted_accounts.contains(&p.author_hex) {
        return true;
    }
    if d.muted_words.is_empty() {
        return false;
    }
    let body = p.body.to_lowercase();
    if d.muted_words
        .iter()
        .any(|w| body.contains(&w.to_lowercase()))
    {
        return true;
    }
    p.poll.as_ref().is_some_and(|poll| {
        poll.options.iter().any(|option| {
            let option = option.to_lowercase();
            d.muted_words
                .iter()
                .any(|w| option.contains(&w.to_lowercase()))
        })
    })
}

#[derive(Serialize)]
pub struct MuteSettings {
    pub words: Vec<String>,
    pub accounts: Vec<UserHit>,
    pub threads: Vec<String>,
}

#[tauri::command(async)]
pub fn get_mutes(state: tauri::State<AppState>) -> Result<MuteSettings, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(MuteSettings {
        words: d.muted_words.clone(),
        accounts: d.muted_accounts.iter().map(|a| user_hit(&d, a, &self_hex)).collect(),
        threads: d.muted_threads.clone(),
    })
}

/// 操作を始めたときのアカウント(世代 `gen`)のデータを書き換えて、同じロックの下で永続化する。
/// 途中で切り替わっていたら書かない(別のアカウントのミュート・リストに混ぜない)。
fn update_for<R>(state: &AppState, gen: u64, f: impl FnOnce(&mut AppData) -> R) -> Result<R, String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    let r = with_app_data(state, f)?;
    crate::persist_vault_locked(state)?;
    // 書き出しに成功した時点で、この永続化に含まれた期限切れメッセージの消去も
    // 確定している(同じ persist_lock の下)。dirty を同じ critical section で下ろす。
    let _ = with_app_data(state, |d| {
        d.expired_purge_dirty = false;
    });
    Ok(r)
}

#[tauri::command(async)]
pub fn set_muted_words(words: Vec<String>, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let mut out: Vec<String> = Vec::new();
    for w in words {
        let w = w.trim().to_string();
        if w.is_empty() || out.iter().any(|x| x.to_lowercase() == w.to_lowercase()) {
            continue;
        }
        if w.chars().count() > MAX_MUTED_WORD_CHARS {
            return Err(format!("語句は {MAX_MUTED_WORD_CHARS} 文字までです"));
        }
        out.push(w);
    }
    if out.len() > MAX_MUTED_WORDS {
        return Err(format!("ミュートできる語句は {MAX_MUTED_WORDS} 件までです"));
    }
    update_for(&state, gen, |d| d.muted_words = out)
}

#[tauri::command(async)]
pub fn mute_account(account: String, muted: bool, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let hex = account.trim().to_ascii_lowercase();
    hex_to_account(&hex).ok_or("invalid account id")?;
    let ok = update_for(&state, gen, |d| {
        d.muted_accounts.retain(|a| *a != hex);
        if muted {
            if d.muted_accounts.len() >= MAX_MUTED_ACCOUNTS {
                return false;
            }
            d.muted_accounts.push(hex.clone());
        }
        true
    })?;
    if !ok {
        return Err(format!("ミュートできるアカウントは {MAX_MUTED_ACCOUNTS} 件までです"));
    }
    Ok(())
}

#[tauri::command(async)]
pub fn mute_thread(post_key: String, muted: bool, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let key = post_key.trim().to_ascii_lowercase();
    social::parse_post_key(&key).ok_or("bad post key")?;
    let ok = update_for(&state, gen, |d| {
        d.muted_threads.retain(|k| *k != key);
        if muted {
            if d.muted_threads.len() >= MAX_MUTED_THREADS {
                return false;
            }
            d.muted_threads.push(key.clone());
        }
        true
    })?;
    if !ok {
        return Err(format!("ミュートできるスレッドは {MAX_MUTED_THREADS} 件までです"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 投稿の削除
// ---------------------------------------------------------------------------

/// 自分の投稿を削除する。削除の投稿(連鎖の正本)を確定・配布してから手元の記録と永続化を
/// 行い、ノード上の置き換え・関係した相手への通知は裏で行う。削除の投稿が確定できなかった
/// ときは何も記録しない(先に記録すると、やり直しが「削除済み」で素通りして削除の投稿が
/// 永久に出ない)。
#[tauri::command(async)]
pub fn delete_post(key: String, app: tauri::AppHandle, state: tauri::State<AppState>) -> Result<(), String> {
    delete_post_with(&state, key, Some(&app))
}

#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn delete_post_core(state: &AppState, key: String) -> Result<(), String> {
    delete_post_with(state, key, None)
}

fn delete_post_with(state: &AppState, key: String, app: Option<&tauri::AppHandle>) -> Result<(), String> {
    delete_post_with_gen(state, key, app, None)
}

fn delete_post_with_gen(
    state: &AppState,
    key: String,
    app: Option<&tauri::AppHandle>,
    expect_gen: Option<u64>,
) -> Result<(), String> {
    let key = key.trim().to_ascii_lowercase();
    let k = social::parse_post_key(&key).ok_or("bad post key")?;
    // 世代を先に読み、以後はこの世代のアカウントだけを扱う(途中で切り替わったら、削除の
    // 投稿を別のアカウントの連鎖に出さない — 出すと 2 つのアカウントの結びつきが分かる)。
    // 呼び出し側が操作を始めた世代を渡すときは、その世代に縛る(取消しの連続した
    // 削除が途中の切り替えで別アカウントに紛れないように)。
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    if expect_gen.is_some_and(|g| g != gen) {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    let self_acc = with_same_client(state, gen, |c| Ok(c.account().account_id()))?;
    if k.author != self_acc {
        return Err("自分の投稿だけを削除できます".into());
    }
    let tomb_ref = format!("{}{key}", social::REF_DELETE);
    let self_hex = hex_encode(&self_acc);
    let (targets, existing_tomb, nodes, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let own = own_node_addrs(state);
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        // 照合はすべて同一性で(連番の違う表記で消した・消された投稿とすれ違わない)。
        let del_id = social::identity_of_post_key(&key);
        if d
            .deleted_posts
            .iter()
            .any(|x| social::identity_of_post_key(x) == del_id)
        {
            return Ok(());
        }
        // 確定済みの削除の投稿(記録の前に落ちた場合や、同期した別の端末のもの)。
        // あれば出し直さず、記録と後始末だけを行う。
        let mut tomb = d
            .timeline
            .iter()
            .find(|p| {
                p.author_hex == self_hex
                    && p.refs.iter().any(|r| {
                        r.strip_prefix(social::REF_DELETE)
                            .is_some_and(|t| social::identity_of_post_key(t) == del_id)
                    })
            })
            .map(social::cached_key);
        // 投稿が触れていた相手(削除を知らせて、相手の手元からも消してもらう)。
        let targets = d
            .timeline
            .iter()
            .find(|p| social::cached_identity(p) == del_id)
            .map(social::notice_targets);
        // 確定済みの削除の投稿がまだ配布待ちなら、その中身(印の前に置く)。
        let mut tomb_bytes = tomb
            .as_ref()
            .and_then(|t| d.pending_posts.iter().find(|p| &p.key == t).map(|p| p.bytes.clone()));
        // タイムラインのキャッシュから押し出されていても、配布待ちの削除の投稿が
        // 残っていればそれを使う(同じ削除の投稿を二重に作らない)。
        if tomb.is_none() {
            if let Some(p) = d.pending_posts.iter().find(|p| {
                kamelio_core::objects::SignedObject::<kamelio_core::objects::PublicPost>::decode_envelope(
                    &p.bytes,
                )
                .ok()
                .is_some_and(|o| {
                    o.payload.author_id == self_acc
                        && o.payload.attachment_refs.iter().any(|r| {
                            r.strip_prefix(social::REF_DELETE)
                                .is_some_and(|t| social::identity_of_post_key(t) == del_id)
                        })
                })
            }) {
                tomb = Some(p.key.clone());
                tomb_bytes = Some(p.bytes.clone());
            }
        }
        (targets, (tomb, tomb_bytes), effective_nodes(&d, &own), NetRoute::from_data(&d))
    };
    let (existing_tomb, existing_bytes) = existing_tomb;
    // タイムラインのキャッシュから押し出されていたら、印で置き換える前にノードの投稿から求める
    // (直通のノードがあればそこから — 削除の操作を Tor の接続待ちで止めない)。
    let targets = targets.unwrap_or_else(|| {
        let direct: Vec<String> = nodes.iter().filter(|a| !routes_via_tor(route, a)).cloned().collect();
        let lookup = if direct.is_empty() { &nodes } else { &direct };
        social::fetch_single_post(state, lookup, &k, route)
            .map(|p| social::notice_targets(&p))
            .unwrap_or_default()
    });
    // 削除の投稿(自分の連鎖に残る正本)。配布だけが失敗した場合も連鎖には確定しているので
    // (待ち行列から配り直される)、削除は済んだものとして続ける。通知先は削除の投稿の待ち行列に
    // 載せ、削除の投稿がノードに置けてから知らせる(先に知らせると相手が確かめられずに捨てる)。
    let (tomb_key, tomb_bytes, notify_now) = match existing_tomb {
        Some(t) => (t, existing_bytes, true),
        None => {
            let p = social::publish_post_with(state, "", vec![tomb_ref], app, Some(gen), &targets)?;
            (social::cached_key(&p.cached), Some(p.bytes), false)
        }
    };
    let unpinned = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        // tombstone の確定後に切り替わっていたら、旧アカウントの後始末を
        // 切り替え後の世代へ混ぜない。元のアカウントへ戻ったとき再実行できる。
        if ensure_generation_locked(state, gen).is_err() {
            return Ok(());
        }
        let unpinned = with_app_data(state, |d| {
            if !d.deleted_posts.contains(&key) {
                d.deleted_posts.push(key.clone());
            }
            if d.deleted_posts.len() > MAX_DELETED {
                let drop = d.deleted_posts.len() - MAX_DELETED;
                d.deleted_posts.drain(..drop);
            }
            // 照合は同一性で(連番の違う表記で消したとき正規表記の写しが残らないように)。
            let del_id = social::identity_of_post_key(&key);
            d.timeline
                .retain(|p| social::cached_identity(p) != del_id);
            social::purge_deleted_vote_ops(d);
            let unpinned = social::identity_of_post_key(&d.pinned_post) == del_id;
            if unpinned {
                d.pinned_post.clear();
            }
            unpinned
        })?;
        crate::persist_vault_locked(state)?;
        unpinned
    };
    let node_key = kamelio_client::social::post_key(&k.author, &k.device, k.key_seq);
    let deleted_key = key;
    let finish = move |state: &AppState| {
        // 別のアカウントへ切り替わっていたら、元のアカウントの後始末をしない(切り替え後の
        // アカウントのノード・端末から元のアカウントの印や通知を出すと結びつきが分かる)。
        // 印は期限延長(refresh_own_posts)で、元のアカウントに戻ったときに置かれる。
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return;
        }
        overwrite_with_marker(state, &nodes, &node_key, tomb_bytes.as_deref().map(|b| (tomb_key.as_str(), b)), route);
        // 確定済みだった削除の投稿(記録の前に落ちた場合など)の通知。まだ待ち行列にあれば
        // 通知先を足して配り直しに任せ(ノードに置けてから知らせる)、無ければ今知らせる。
        if notify_now && !targets.is_empty() {
            let queued = social::begin_in_flight(&tomb_key) && {
                let q = add_pending_targets(state, gen, &tomb_key, &targets);
                social::end_in_flight(&tomb_key);
                q
            };
            if !queued {
                social::send_notices(state, gen, &targets, &tomb_key);
            }
        }
        // 固定していた投稿なら、公開中のプロフィールの拡張からも外す。
        if unpinned {
            let _ = publish_profile_ext_with(state, Some(ExtChange::Unpin(deleted_key)), None, Some(gen));
        }
    };
    match app {
        Some(app) => {
            let app = app.clone();
            crate::platform::spawn("kamelio-delete", move || {
                use tauri::Manager;
                let state = app.state::<AppState>();
                finish(&state);
            });
        }
        None => finish(state),
    }
    Ok(())
}

/// 投票を取り消す。対象に投じた自分の投票の投稿をすべて削除する(削除は取消し — 
/// 1 つ前の投票に戻るのではなく、全部取り消すのが「取り消し」の期待どおり)。
/// 投票の投稿は一覧に出ないので、通常の削除のメニューに辿り着けない。この経路は
/// 対象の投稿キーから自分の投票操作をたどって削除する。
#[tauri::command(async)]
pub fn withdraw_vote(target: String, app: tauri::AppHandle, state: tauri::State<AppState>) -> Result<(), String> {
    withdraw_vote_with(&state, &target, Some(&app))
}

#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn withdraw_vote_core(state: &AppState, target: &str) -> Result<(), String> {
    withdraw_vote_with(state, target, None)
}

fn withdraw_vote_with(state: &AppState, target: &str, app: Option<&tauri::AppHandle>) -> Result<(), String> {
    let target = target.trim().to_ascii_lowercase();
    social::parse_post_key(&target).ok_or("bad post key")?;
    // ロック順序の規律(app_data を持ったまま client を取らない)に従い、
    // アカウントは先に確かめる。途中で切り替わったら delete_post_with が
    // それぞれの世代確認で止まる。
    let scope = social::ViewerScope::capture(state)?;
    let gen = scope.gen;
    let self_hex = scope.viewer_hex.clone();
    let (mut keys, ended) = {
        // アカウント切り替えは persist_lock を持って行われるので、先にそれを
        // 取ってから世代とデータを読む — 読み取りの途中で切り替わって
        // 世代とデータの裂けた組合せを見ない。
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        let id = social::identity_of_post_key(&target);
        let mut keys: Vec<String> = Vec::new();
        // 操作の記録(対象ごと 4 件まで)にあるもの。
        for o in d
            .my_vote_ops
            .iter()
            .filter(|o| social::identity_of_post_key(&o.target) == id)
            .filter(|o| !social::vote_op_deleted(&d, &o.post_key))
        {
            keys.push(o.post_key.clone());
        }
        // 操作の枠から溢れた古い票(グローバル上限による truncate や削除済み操作の
        // 掃除で件数が 4 未満に減った場合も含む)を、タイムライン・通知のキャッシュから拾う。
        // 5 回以上投票し直したあとでも、古い票が残って取消しが効かない状態にならないように
        // する。ノード履歴の探索は下で常に行う。
        for p in d.timeline.iter().chain(d.inbound.iter()) {
            if p.author_hex != self_hex {
                continue;
            }
            let Some(t) = social::vote_target_of_pub(p) else {
                continue;
            };
            if social::identity_of_post_key(&t) != id {
                continue;
            }
            let key = social::cached_key(p);
            if !social::vote_op_deleted(&d, &key) && !keys.iter().any(|k| social::identity_of_post_key(k) == social::identity_of_post_key(&key)) {
                keys.push(key);
            }
        }
        // 終了した poll の取消しは結果を確定後に変えてしまうので断る
        // (対象が手元に無い・確かめられないときは従来どおり通す)。
        let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
        let ended = social::find_cached_full_pub(&d, &foreign, &target)
            .and_then(|(p, _)| p.poll)
            .is_some_and(|poll| crate::engine::now() > poll.end);
        (keys, ended)
    };
    if ended {
        return Err("終了した投票は取り消せません".into());
    }
    // 操作の記録が別要因で減っていても古い投票投稿がノードに残っている可能性が
    // あるため、常に自分の過去投稿も確かめる。
    if let Some(history) = social::fetch_own_profile_history(state, &scope) {
        let history = history.posts;
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let changed = with_app_data(state, |d| record_own_deletions(d, &self_hex, &history))?;
        if changed {
            crate::persist_vault_locked(state)?;
        }
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        let id = social::identity_of_post_key(&target);
        for p in &history {
            if p.author_hex != self_hex {
                continue;
            }
            let Some(t) = social::vote_target_of_pub(p) else {
                continue;
            };
            if social::identity_of_post_key(&t) != id {
                continue;
            }
            let key = social::cached_key(p);
            if !social::vote_op_deleted(&d, &key)
                && !keys.iter().any(|k| {
                    social::identity_of_post_key(k) == social::identity_of_post_key(&key)
                })
            {
                keys.push(key);
            }
        }
    }
    if keys.is_empty() {
        return Err("取り消す投票がありません".into());
    }
    for key in keys {
        // 既に削除済みのものは delete_post_with の側で素通りになる。
        // 世代は操作を始めたものに縛る — 途中で切り替わったら続きは出さない
        // (別アカウントの連鎖に元アカウントの削除が紛れない)。
        delete_post_with_gen(state, key, app, Some(gen))?;
    }
    Ok(())
}

/// ノード上の投稿を削除の印で置き換える(届かなかったノードは期限切れで消える)。`nodes` は
/// 削除を始めたアカウントのノード(世代を確かめて読んだもの — ここで読み直すと、切り替え後の
/// アカウントのノードに元のアカウントの投稿キーを出してしまう)。
///
/// ノードは著者の削除の投稿を確かめた投稿にだけ印を受け付けるので、`tomb`(削除の投稿の
/// キーと中身)があれば同じ接続で先に置く(裏で Tor 経由の配布が続いている・配布に失敗した
/// ノードでも印が拒否されないように)。拒否されたノードは自分の投稿の置き直し
/// (`refresh_own_posts` — 削除の投稿を先に置く)で後から届く。
pub(crate) fn overwrite_with_marker(
    state: &AppState,
    nodes: &[String],
    node_key: &[u8],
    tomb: Option<(&str, &[u8])>,
    route: NetRoute,
) {
    let expires = now() + OBJECT_TTL_SECS;
    let tomb = tomb.and_then(|(k, b)| {
        let k = social::parse_post_key(k)?;
        Some((kamelio_client::social::post_key(&k.author, &k.device, k.key_seq), b))
    });
    for addr in nodes {
        if let Ok(mut conn) = connect_node(state, addr, route) {
            if let Some((tk, tb)) = &tomb {
                let _ = conn.put_object(kamelio_net::protocol::objkind::POST, tk, 1, tb, expires);
            }
            let _ = conn.put_object(
                kamelio_net::protocol::objkind::POST,
                node_key,
                DELETED_MARKER_VERSION,
                DELETED_MARKER,
                expires,
            );
        }
    }
}

/// 自分が削除した投稿のキー(この端末の記録と、同期した削除の投稿 — 別の端末での削除も含む)。
pub(crate) fn own_deleted_keys(d: &AppData) -> Vec<String> {
    let mut out = d.deleted_posts.clone();
    for p in &d.timeline {
        for t in p.refs.iter().filter_map(|r| r.strip_prefix(social::REF_DELETE)) {
            if t.split('.').next() == Some(p.author_hex.as_str()) && !out.iter().any(|x| x == t) {
                out.push(t.to_string());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// フォロワー
// ---------------------------------------------------------------------------

fn user_hit(d: &AppData, hex: &str, self_hex: &str) -> UserHit {
    let (mut name, avatar, _) = social::identity_of(d, hex, self_hex);
    if name.ends_with('…') {
        if let Some(f) = d.followers.iter().find(|f| f.account_hex == hex && !f.name.is_empty()) {
            name = f.name.clone();
        }
    }
    UserHit {
        account: hex.to_string(),
        name,
        avatar,
        following: d.contacts.iter().any(|c| c.account_hex == hex && c.follow),
    }
}

/// 自分をフォローしているアカウント(フォローの通知を確かめたもの。新しい順)。
#[tauri::command(async)]
pub fn list_followers(state: tauri::State<AppState>) -> Result<Vec<UserHit>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(d.followers
        .iter()
        .filter(|f| !d.blocked.contains(&f.account_hex))
        .map(|f| user_hit(&d, &f.account_hex, &self_hex))
        .collect())
}

/// フォロー中のアカウント。
#[tauri::command(async)]
pub fn list_following(state: tauri::State<AppState>) -> Result<Vec<UserHit>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(d.contacts
        .iter()
        .filter(|c| c.follow && !d.blocked.contains(&c.account_hex))
        .map(|c| user_hit(&d, &c.account_hex, &self_hex))
        .collect())
}

// ---------------------------------------------------------------------------
// プロフィールの拡張(ヘッダー画像・固定投稿)
// ---------------------------------------------------------------------------

/// 相手のプロフィールの拡張の値を検査する(形の合わないもの・他人の投稿の固定は捨てる)。
pub(crate) fn sanitize_ext(hex: &str, header: &str, pinned: &str) -> (String, String) {
    let header = if media::is_image_ref(header) {
        header.to_string()
    } else {
        String::new()
    };
    let pinned = match social::parse_post_key(pinned) {
        Some(k) if hex_encode(&k.author) == hex => pinned.to_ascii_lowercase(),
        _ => String::new(),
    };
    (header, pinned)
}

/// プロフィールの拡張への変更(変える項目だけを持つ。もう一方の項目は、別の端末が出した
/// より新しい版があればそれを引き継ぐ — 手元の古い値で上書きしない)。
pub(crate) enum ExtChange {
    Header(String),
    Pinned(String),
    /// 固定がこの投稿のままなら外す(削除した投稿。別の端末がその後に別の投稿を固定して
    /// いたら、そちらは残す)。
    Unpin(String),
    /// フォロー・フォロワー一覧の公開設定を変更する。
    PublishFollows {
        following: bool,
        followers: bool,
    },
    /// 公開設定がオンのときだけ最新のフォロー・フォロワー一覧で再公開する。
    RefreshFollows,
    /// 運営中の公開ノードアドレス一覧(空配列で解除)。
    OperatorNodes(Vec<String>),
}

pub(crate) fn collect_follow_ids<'a>(
    self_hex: &str,
    iter: impl Iterator<Item = &'a str>,
) -> Vec<kamelio_core::keys::AccountId> {
    let mut seen: HashSet<kamelio_core::keys::AccountId> = HashSet::new();
    let mut out = Vec::new();
    for hex in iter {
        if hex == self_hex {
            continue;
        }
        let Some(acc) = hex_to_account(hex) else {
            continue;
        };
        if seen.insert(acc) {
            out.push(acc);
            if out.len() >= kamelio_core::objects::PROFILE_EXT_MAX_FOLLOW_ENTRIES {
                break;
            }
        }
    }
    out
}

/// プロフィールの拡張を公開する。まず別の端末が出したより新しい版を取り込み、`update` が
/// あればその項目だけを変える。None なら保存済みの値を出し直す。
///
/// 直通のノードを先に使い、Tor 経由のノード(.onion・strict モード)は `app` があれば裏で
/// 置く(準備と接続に数十秒〜数分かかることがあり、固定・ヘッダーの変更で待たせないため —
/// 投稿の配布と同じ)。直通のノードが無いときだけ Tor の分を待つ。
///
/// `expect_gen` は操作を始めたときのアカウントの世代(途中で切り替わっていたら出さない)。
pub(crate) fn publish_profile_ext_with(
    state: &AppState,
    update: Option<ExtChange>,
    app: Option<&tauri::AppHandle>,
    expect_gen: Option<u64>,
) -> Result<(), String> {
    // 運営ノードは公開・署名する前に必ず同じ規則で正規化する。
    let update = match update {
        Some(ExtChange::OperatorNodes(addrs)) => Some(ExtChange::OperatorNodes(
            normalize_operator_nodes(&addrs)?,
        )),
        other => other,
    };
    let own = own_node_addrs(state);
    let (gen, nodes, revoked, published, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        if expect_gen.is_some_and(|g| g != gen) {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        (
            gen,
            effective_nodes(&d, &own),
            d.device_revoked,
            d.last_identity_publish > 0,
            NetRoute::from_data(&d),
        )
    };
    if revoked {
        return Err("device revoked".into());
    }
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let (acc, root_vk) = with_same_client(state, gen, |c| {
        Ok((c.account().account_id(), c.account().root().verifying_key()))
    })?;
    let (via_tor, direct): (Vec<String>, Vec<String>) = nodes.iter().cloned().partition(|a| routes_via_tor(route, a));
    // 別の端末が出した版(より新しければ、出し直しではそちらを引き継ぐ)。直通のノードが
    // あればそこから読む(公式ノードは直通と .onion の両方で同じ内容を持つ)。
    // 1 つのノードからも読めなかったら出さない(別の端末が出したより新しい版を確かめられないまま
    // 手元の古い値を新しい版で出すと、その変更を上書きしてしまう)。直通のノードで読めなければ
    // Tor 経由のノードも試す。
    let mut seen: Option<kamelio_core::objects::ProfileExt> = None;
    let mut checked = false;
    for addr in direct.iter().chain(via_tor.iter()) {
        if checked && !direct.is_empty() && via_tor.contains(addr) {
            break;
        }
        if let Ok(mut conn) = connect_node(state, addr, route) {
            match Client::fetch_profile_ext(&mut conn, &acc, &root_vk) {
                Ok(Some(e)) => {
                    checked = true;
                    if seen.as_ref().is_none_or(|s| e.version > s.version) {
                        seen = Some(e);
                    }
                }
                Ok(None) => checked = true,
                // ノードは答えたが中身が確かめられない(壊れた・偽の拡張)。無いものとして扱う。
                Err(kamelio_client::ClientError::Core(_) | kamelio_client::ClientError::Verification) => checked = true,
                Err(_) => {}
            }
        }
    }
    if !checked {
        return Err("ノードから現在のプロフィールを取得できませんでした".into());
    }
    let now = now();
    // 失敗時に profile_ext_dirty を戻す(版が進んでいなければ)。
    fn restore_dirty(state: &AppState, gen: u64, version: u64) {
        let _ = (|| -> Result<(), String> {
            let _publishing = state.publish_lock.lock().map_err(|_| "lock poisoned")?;
            let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
                return Ok(());
            }
            let marked = with_app_data(state, |d| {
                if d.profile_ext_version > version {
                    return false;
                }
                d.profile_ext_dirty = true;
                true
            })?;
            if marked {
                crate::persist_vault_locked(state)?;
            }
            Ok(())
        })();
    }
    let (version, header, pinned, pub_following, pub_followers, op_nodes) = {
        let _publishing = state.publish_lock.lock().map_err(|_| "lock poisoned")?;
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let self_hex = hex_encode(&acc);
        let (r, touched) = with_app_data(state, |d| {
            let mut touched = false;
            let seen_version = seen.as_ref().map_or(0, |s| s.version);
            if let Some(s) = seen.as_ref().filter(|s| s.version > d.profile_ext_version) {
                let (h, p) = sanitize_ext(&self_hex, &s.header_ref, &s.pinned);
                d.profile_header = h;
                d.pinned_post = p;
                // フォロー中・フォロワー一覧の公開設定も版の新しい方に揃える。
                // 揃えないと、片方の端末で有効にした公開を、もう片方の端末の出し直し
                // (固定投稿・ヘッダーの変更や 3 日ごとの自動再公開)が設定ごと消してしまう。
                // トグル操作はこの後に適用されるので、利用者の明示的な変更が常に勝つ。
                d.publish_following = s.following.is_some();
                d.publish_followers = s.followers.is_some();
                d.operator_nodes = sanitize_operator_nodes(&s.operator_nodes);
                touched = true;
            }
            // 外す対象が手元でもノード上の最新の版でも固定されていなければ、変えるものは
            // 無い(出し直さない)。手元は削除の時点で先に外していることがある。
            let mut unchanged = false;
            match &update {
                Some(ExtChange::Header(h)) => {
                    d.profile_header = h.clone();
                    touched = true;
                }
                Some(ExtChange::Pinned(p)) => {
                    d.pinned_post = p.clone();
                    touched = true;
                }
                Some(ExtChange::Unpin(k)) => {
                    // 照合は同一性で(連番の違う表記で固定・削除されても外れるように)。
                    let kid = social::identity_of_post_key(k);
                    let on_node = seen.as_ref().is_some_and(|s| {
                        social::identity_of_post_key(
                            &sanitize_ext(&self_hex, &s.header_ref, &s.pinned).1,
                        ) == kid
                    });
                    if social::identity_of_post_key(&d.pinned_post) == kid {
                        d.pinned_post.clear();
                        touched = true;
                    } else if !on_node {
                        unchanged = true;
                    }
                }
                Some(ExtChange::PublishFollows {
                    following,
                    followers,
                }) => {
                    d.publish_following = *following;
                    d.publish_followers = *followers;
                    touched = true;
                }
                Some(ExtChange::RefreshFollows) if !d.publish_following && !d.publish_followers => {
                    unchanged = true;
                }
                Some(ExtChange::OperatorNodes(addrs)) => {
                    d.operator_nodes = addrs.clone();
                    touched = true;
                }
                Some(ExtChange::RefreshFollows) | None => {}
            }
            if !d.profile_header.is_empty() {
                media::remember_own_attachments(d, std::slice::from_ref(&d.profile_header.clone()));
                touched = true;
            }
            // まだ何も出していない(し、出すものも無い)なら公開しない。
            if unchanged
                || (update.is_none()
                    && seen.is_none()
                    && d.profile_header.is_empty()
                    && d.pinned_post.is_empty()
                    && !d.publish_following
                    && !d.publish_followers
                    && d.operator_nodes.is_empty())
            {
                // 再公開の必要が無い(非公開のまま等)ので、保留の印は解く。
                if matches!(update, None | Some(ExtChange::RefreshFollows)) {
                    if d.profile_ext_dirty {
                        touched = true;
                    }
                    d.profile_ext_dirty = false;
                }
                return (None, touched);
            }
            d.profile_ext_version = now.max(d.profile_ext_version.max(seen_version).saturating_add(1));
            // この版を公開する。通信に失敗したら下で印を戻す(次の自動再公開でやり直す)。
            // ここを同じロック内で消すことで、公開中に別の変化が印を立てた場合は消さない。
            d.profile_ext_dirty = false;
            let blocked: HashSet<&str> = d.blocked.iter().map(String::as_str).collect();
            let following_ids = d.publish_following.then(|| {
                collect_follow_ids(
                    &self_hex,
                    d.contacts
                        .iter()
                        .filter(|c| c.follow && !blocked.contains(c.account_hex.as_str()))
                        .map(|c| c.account_hex.as_str()),
                )
            });
            let followers_ids = d.publish_followers.then(|| {
                collect_follow_ids(
                    &self_hex,
                    d.followers
                        .iter()
                        .filter(|f| !blocked.contains(f.account_hex.as_str()))
                        .map(|f| f.account_hex.as_str()),
                )
            });
            (
                Some((
                    d.profile_ext_version,
                    d.profile_header.clone(),
                    d.pinned_post.clone(),
                    following_ids,
                    followers_ids,
                    d.operator_nodes.clone(),
                )),
                true,
            )
        })?;
        let Some(r) = r else {
            // 早期 return でも、他端末の拡張取り込み・公開設定・dirty の変化を
            // ディスクに残す(残さないと再起動後に古い設定で再公開して巻き戻る)。
            if touched {
                crate::persist_vault_locked(state)?;
            }
            return Ok(());
        };
        crate::persist_vault_locked(state)?;
        r
    };
    // 身元(ルート鍵)を出す前は誰も検証できないので、値の保存だけにする(公開時に出る)。
    if !published {
        return Ok(());
    }
    let expires = now + OBJECT_TTL_SECS;
    let ext_obj = match with_same_client(state, gen, |c| {
        let ext = kamelio_core::objects::ProfileExt {
            account: acc,
            version,
            created_at: now,
            header_ref: header.clone(),
            pinned: pinned.clone(),
            following: pub_following.clone(),
            followers: pub_followers.clone(),
            operator_nodes: op_nodes.clone(),
            legacy_operator_node: false,
        };
        kamelio_core::objects::SignedObject::sign(ext, c.account().root().signing_key())
            .and_then(|s| s.encode_envelope())
                .map_err(|_| "publish failed".to_string())
    }) {
        Ok(v) => v,
        Err(e) => {
            restore_dirty(state, gen, version);
            return Err(e);
        }
    };
    let put = move |state: &AppState, nodes: &[String]| -> usize {
        let mut ok = 0usize;
        for addr in nodes {
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
                break;
            }
            if let Ok(mut conn) = connect_node(state, addr, route) {
                if conn
                    .put_object(
                        kamelio_net::protocol::objkind::PROFILE_EXT,
                        &acc,
                        version,
                        &ext_obj,
                        expires,
                    )
                    .is_ok()
                {
                    ok += 1;
                }
            }
        }
        ok
    };
    let mut ok = put(state, &direct);
    if !via_tor.is_empty() {
        match app {
            Some(app) if ok > 0 => {
                let app = app.clone();
                crate::platform::spawn("kamelio-ext-tor", move || {
                    use tauri::Manager;
                    let state = app.state::<AppState>();
                    let _ = put(&state, &via_tor);
                });
            }
            _ => ok += put(state, &via_tor),
        }
    }
    if ok == 0 {
        // 公開できなかったので再公開の印を戻す(新しい版が既に別の公開で進んでいれば
        // そちらが現在の内容を出しているので触らない)。
        restore_dirty(state, gen, version);
        return Err("どのノードにも公開できませんでした".into());
    }
    Ok(())
}

/// 自動再公開(識別情報と一緒に 3 日ごと)。
pub(crate) fn publish_profile_ext_core(state: &AppState) -> Result<(), String> {
    publish_profile_ext_with(state, None, None, None)
}

/// 身元を公開した直後に、手元に値があればプロフィールの拡張も出す(身元の公開前に設定した
/// ヘッダー・固定投稿が 3 日後の自動再公開まで出ないことを防ぐ)。
pub(crate) fn publish_profile_ext_if_set(state: &AppState, app: Option<&tauri::AppHandle>) {
    let set = state
        .app_data
        .lock()
        .map(|d| {
            !d.profile_header.is_empty()
                || !d.pinned_post.is_empty()
                || d.publish_following
                || d.publish_followers
                || !d.operator_nodes.is_empty()
        })
        .unwrap_or(false);
    if set {
        let _ = publish_profile_ext_with(state, None, app, None);
    }
}

#[derive(Serialize)]
pub struct PublishFollowsInfo {
    pub following: bool,
    pub followers: bool,
}

#[tauri::command]
pub fn get_publish_follows(state: tauri::State<AppState>) -> Result<PublishFollowsInfo, String> {
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(PublishFollowsInfo {
        following: d.publish_following,
        followers: d.publish_followers,
    })
}

/// フォロー・フォロワー一覧の公開設定を切り替える(オンで公開、オフで非公開に戻して再公開)。
#[tauri::command(async)]
pub fn set_publish_follows(
    following: bool,
    followers: bool,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    set_publish_follows_core(&state, following, followers, Some(&app))
}

pub(crate) fn set_publish_follows_core(
    state: &AppState,
    following: bool,
    followers: bool,
    app: Option<&tauri::AppHandle>,
) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    publish_profile_ext_with(
        state,
        Some(ExtChange::PublishFollows {
            following,
            followers,
        }),
        app,
        Some(gen),
    )
}

/// フォロー・フォロワー公開設定がオンなら裏でプロフィール拡張を更新する。
pub(crate) fn spawn_refresh_follows_if_published(
    state: &AppState,
    app: Option<&tauri::AppHandle>,
) {
    // 先に再公開の印を永続化しておく。起動中に通信が失敗したり、直後に終了しても
    // 次のポーリングの自動再公開(run_republish)が拾ってやり直せる。
    let gen = {
        let Ok(_persist) = state.persist_lock.lock() else {
            return;
        };
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let on = with_app_data(state, |d| {
            if !d.publish_following && !d.publish_followers {
                return false;
            }
            d.profile_ext_dirty = true;
            true
        })
        .unwrap_or(false);
        if !on {
            return;
        }
        if crate::persist_vault_locked(state).is_err() {
            return;
        }
        gen
    };
    if let Some(app) = app {
        let app = app.clone();
        crate::platform::spawn("kamelio-follows-ext", move || {
            use tauri::Manager;
            let st = app.state::<AppState>();
            let _ = publish_profile_ext_with(&st, Some(ExtChange::RefreshFollows), Some(&app), Some(gen));
        });
    } else {
        let _ = publish_profile_ext_with(state, Some(ExtChange::RefreshFollows), None, Some(gen));
    }
}

/// 投稿をプロフィールに固定する(`key` が空なら外す)。
#[tauri::command(async)]
pub fn pin_post(key: String, app: tauri::AppHandle, state: tauri::State<AppState>) -> Result<(), String> {
    pin_post_core(&state, &key, Some(&app))
}

pub(crate) fn pin_post_core(state: &AppState, key: &str, app: Option<&tauri::AppHandle>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let key = key.trim().to_ascii_lowercase();
    if !key.is_empty() {
        let k = social::parse_post_key(&key).ok_or("bad post key")?;
        let self_acc = with_same_client(state, gen, |c| Ok(c.account().account_id()))?;
        if k.author != self_acc {
            return Err("自分の投稿だけを固定できます".into());
        }
        // 削除の確認は同一性で(エイリアス表記で消した投稿を固定できないように)。
        let kid = social::identity_of_post_key(&key);
        let deleted = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| {
                own_deleted_keys(&d)
                    .iter()
                    .any(|x| social::identity_of_post_key(x) == kid)
            })?;
        if deleted {
            return Err("削除した投稿は固定できません".into());
        }
    }
    publish_profile_ext_with(state, Some(ExtChange::Pinned(key)), app, Some(gen))
}

/// ヘッダー画像を設定する(添付参照。空文字で外す)。
#[tauri::command(async)]
pub fn set_profile_header(header: String, app: tauri::AppHandle, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let header = header.trim().to_string();
    if !header.is_empty() && !media::is_image_ref(&header) {
        return Err("bad attachment".into());
    }
    publish_profile_ext_with(&state, Some(ExtChange::Header(header)), Some(&app), Some(gen))
}

// ---------------------------------------------------------------------------
// リスト
// ---------------------------------------------------------------------------

/// リストのためだけに同期するメンバー(フォローしていない相手。上限つき — フォロー中の
/// 相手は通常のタイムライン同期に入るので枠を使わない)。
pub(crate) fn list_members(d: &AppData) -> Vec<String> {
    let followed: HashSet<&str> = d
        .contacts
        .iter()
        .filter(|c| c.follow)
        .map(|c| c.account_hex.as_str())
        .collect();
    let mut out: Vec<String> = Vec::new();
    for m in d.lists.iter().flat_map(|l| l.members.iter()) {
        if out.len() >= MAX_LIST_ONLY_SYNC {
            break;
        }
        if !followed.contains(m.account_hex.as_str()) && !out.contains(&m.account_hex) {
            out.push(m.account_hex.clone());
        }
    }
    out
}

#[derive(Serialize)]
pub struct ListInfo {
    pub id: String,
    pub name: String,
    pub members: Vec<UserHit>,
}

#[tauri::command(async)]
pub fn get_lists(state: tauri::State<AppState>) -> Result<Vec<ListInfo>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(d.lists
        .iter()
        .map(|l| ListInfo {
            id: l.id.clone(),
            name: l.name.clone(),
            members: l
                .members
                .iter()
                .map(|m| {
                    let mut h = user_hit(&d, &m.account_hex, &self_hex);
                    if h.name.ends_with('…') && !m.name.is_empty() {
                        h.name = m.name.clone();
                    }
                    h
                })
                .collect(),
        })
        .collect())
}

fn list_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() {
        return Err("リストの名前を入力してください".into());
    }
    if n.chars().count() > MAX_LIST_NAME_CHARS {
        return Err(format!("リストの名前は {MAX_LIST_NAME_CHARS} 文字までです"));
    }
    Ok(n.to_string())
}

#[tauri::command(async)]
pub fn create_list(name: String, state: tauri::State<AppState>) -> Result<String, String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let name = list_name(&name)?;
    let id = update_for(&state, gen, |d| {
        if d.lists.len() >= MAX_LISTS {
            return None;
        }
        let next = d.lists.iter().filter_map(|l| l.id.parse::<u64>().ok()).max().map_or(1, |m| m + 1);
        let id = next.to_string();
        d.lists.push(UserList {
            id: id.clone(),
            name,
            members: Vec::new(),
        });
        Some(id)
    })?
    .ok_or_else(|| format!("リストは {MAX_LISTS} 個までです"))?;
    Ok(id)
}

#[tauri::command(async)]
pub fn rename_list(id: String, name: String, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let name = list_name(&name)?;
    let found = update_for(&state, gen, |d| {
        d.lists.iter_mut().find(|l| l.id == id).map(|l| l.name = name).is_some()
    })?;
    if !found {
        return Err("list not found".into());
    }
    Ok(())
}

#[tauri::command(async)]
pub fn delete_list(id: String, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_for(&state, gen, |d| d.lists.retain(|l| l.id != id))
}

/// リストにアカウントを足す・外す。足すときは表示名をノードから取る(連絡先でない相手)。
#[tauri::command(async)]
pub fn set_list_member(
    id: String,
    account: String,
    member: bool,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    // 世代と viewer を先に確定する(名前の問い合わせの間に切り替わったら、
    // 別アカウントのリスト・表示名キャッシュに書かない)。
    let scope = social::ViewerScope::capture(&state)?;
    let gen = scope.gen;
    let hex = account.trim().to_ascii_lowercase();
    let acc = hex_to_account(&hex).ok_or("invalid account id")?;
    let self_hex = scope.viewer_hex.as_str();
    let mut name = String::new();
    if member {
        let known = state
            .app_data
            .lock()
            .map(|d| social::identity_of(&d, &hex, self_hex).0)
            .unwrap_or_default();
        if known.ends_with('…') {
            let own = own_node_addrs(&state);
            let nodes = state
                .app_data
                .lock()
                .map_err(|_| "lock poisoned")
                .map(|d| search_nodes(&d, &own))?;
            let mut conns = NodeConns::new(&state, &nodes, scope.route);
            name = social::fetch_display(&state, &mut conns, &acc, &scope)
                .map(|(n, _)| n)
                .unwrap_or_default();
        } else {
            name = known;
        }
    }
    update_for(&state, gen, |d| {
        let Some(l) = d.lists.iter_mut().find(|l| l.id == id) else {
            return Err("list not found".to_string());
        };
        l.members.retain(|m| m.account_hex != hex);
        if member {
            if l.members.len() >= MAX_LIST_MEMBERS {
                return Err(format!("1 つのリストに追加できるのは {MAX_LIST_MEMBERS} 人までです"));
            }
            l.members.push(ListMember {
                account_hex: hex.clone(),
                name: name.clone(),
            });
        }
        Ok(())
    })?
}

/// リストのタイムライン(メンバーの投稿、新しい順)。投稿の同期は通常のタイムライン同期が行う。
#[tauri::command(async)]
pub fn list_timeline(id: String, state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let l = d.lists.iter().find(|l| l.id == id).ok_or("list not found")?;
    let members: HashSet<&str> = l.members.iter().map(|m| m.account_hex.as_str()).collect();
    let agg = social::aggregate(&d, &self_hex);
    let mut out: Vec<PostInfo> = d
        .timeline
        .iter()
        .filter(|p| members.contains(p.author_hex.as_str()) && !d.blocked.contains(&p.author_hex))
        .filter(|p| social::displayable(p, &agg) && !is_muted(&d, p, &self_hex))
        .filter_map(|p| crate::engine::moderation::visible_post_info(&d, p, &self_hex, &agg))
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    out.truncate(200);
    Ok(out)
}

// ---------------------------------------------------------------------------
// おすすめのアカウント(手元の情報だけから)
// ---------------------------------------------------------------------------

/// フォローしていないアカウントのうち、フォロワー(フォローバック)、フォロー中の人が
/// 返信・引用・リポスト・メンションした相手、「みんなの投稿」で見かけた相手を数えて並べる。
#[tauri::command(async)]
pub fn suggest_accounts(state: tauri::State<AppState>) -> Result<Vec<UserHit>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let foreign: Vec<CachedPost> = state
        .foreign_posts
        .lock()
        .map(|f| f.iter().cloned().collect())
        .unwrap_or_default();
    let following: HashSet<&str> = d
        .contacts
        .iter()
        .filter(|c| c.follow)
        .map(|c| c.account_hex.as_str())
        .collect();
    let skip = |h: &str| {
        h == self_hex
            || following.contains(h)
            || d.blocked.iter().any(|b| b == h)
            || d.muted_accounts.iter().any(|m| m == h)
            || hex_to_account(h).is_none()
    };
    let mut score: HashMap<String, u32> = HashMap::new();
    for f in &d.followers {
        if !skip(&f.account_hex) {
            *score.entry(f.account_hex.clone()).or_default() += 5;
        }
    }
    for p in d.timeline.iter().filter(|p| following.contains(p.author_hex.as_str())) {
        for r in &p.refs {
            let target = [social::REF_REPLY, social::REF_REPOST]
                .iter()
                .find_map(|pre| r.strip_prefix(pre))
                .and_then(|t| t.split('.').next())
                .or_else(|| r.strip_prefix(social::REF_MENTION));
            if let Some(t) = target.filter(|t| !skip(t)) {
                *score.entry(t.to_string()).or_default() += 2;
            }
        }
    }
    for p in &foreign {
        if !skip(&p.author_hex) {
            *score.entry(p.author_hex.clone()).or_default() += 1;
        }
    }
    let mut ranked: Vec<(String, u32)> = score.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(ranked
        .into_iter()
        .take(MAX_SUGGESTIONS)
        .map(|(h, _)| user_hit(&d, &h, &self_hex))
        .collect())
}

#[cfg(all(test, not(kamelio_web)))]
mod tests {
    use super::*;

    #[test]
    fn disappear_timer_counts_from_setting_time() {
        let peer = "aa".repeat(32);
        let group = "bb".repeat(32);
        let set_at = 1_000u64;
        let ttl = 86_400u64;
        let mut d = AppData::new();
        d.dm_disappear_secs.push((peer.clone(), ttl, set_at));
        d.group_disappear_secs.push((group.clone(), ttl, set_at));
        // 設定より前に送られたメッセージ(旧実装では設定直後に消えていた)。
        d.messages.push(StoredMessage {
            id: "old-dm".into(),
            peer_hex: peer.clone(),
            from_me: false,
            body: "old".into(),
            at: 100,
            atts: Vec::new(),
            unsent: false,
        });
        d.group_messages.push(StoredGroupMessage {
            id: "old-g".into(),
            group_hex: group.clone(),
            sender_hex: peer.clone(),
            body: "old".into(),
            at: 100,
            mid: None,
            reply: None,
        });
        d.notifications.push(Notif {
            id: format!("dm:{peer}"),
            kind: "dm".into(),
            actor_hex: peer.clone(),
            post_key: String::new(),
            text: "old".into(),
            at: 100,
            event_at: 100,
        });
        // 設定後のメッセージは送信時刻から数える。
        d.messages.push(StoredMessage {
            id: "new-dm".into(),
            peer_hex: peer.clone(),
            from_me: true,
            body: "new".into(),
            at: set_at + 1_000,
            atts: Vec::new(),
            unsent: false,
        });
        d.group_messages.push(StoredGroupMessage {
            id: "new-g".into(),
            group_hex: group.clone(),
            sender_hex: peer.clone(),
            body: "new".into(),
            at: set_at + 1_000,
            mid: None,
            reply: None,
        });

        // 設定から指定時間の直前までは、設定前のメッセージも表示上も消えない。
        let before = set_at + ttl - 1;
        assert!(!is_dm_expired(&d, &peer, 100, before));
        assert!(!is_group_msg_expired(&d, &group, 100, before));
        assert!(!purge_expired_messages(&mut d, before));
        assert_eq!(d.messages.len(), 2);
        assert_eq!(d.group_messages.len(), 2);
        assert_eq!(d.notifications.len(), 1);
        assert!(is_dm_expired(&d, &peer, 100, set_at + ttl));
        assert!(is_group_msg_expired(&d, &group, 100, set_at + ttl));
        // 設定から指定時間が過ぎると古いメッセージと通知の抜粋が消え、設定後のものは残る。
        assert!(purge_expired_messages(&mut d, set_at + ttl));
        assert_eq!(d.messages.len(), 1);
        assert_eq!(d.messages[0].id, "new-dm");
        assert_eq!(d.group_messages.len(), 1);
        assert_eq!(d.group_messages[0].id, "new-g");
        assert!(d.notifications.is_empty());
        // 設定後のメッセージは送信時刻から指定時間で消える。
        assert!(!is_dm_expired(&d, &peer, set_at + 1_000, set_at + 1_000 + ttl - 1));
        assert!(is_dm_expired(&d, &peer, set_at + 1_000, set_at + 1_000 + ttl));
        assert!(purge_expired_messages(&mut d, set_at + 1_000 + ttl));
        assert!(d.messages.is_empty());
        assert!(d.group_messages.is_empty());
        // 旧 Vault の group_disappear_secs(設定時刻なし)はメッセージ時刻基準のまま。
        let old = Value::map(vec![(
            "grdis",
            Value::Array(vec![Value::map(vec![
                ("g", Value::text(group.clone())),
                ("t", Value::Uint(ttl)),
            ])]),
        )]);
        let mut legacy = AppData::new();
        decode(&old, &mut legacy);
        assert_eq!(legacy.group_disappear_secs, vec![(group.clone(), ttl, 0)]);
        assert!(is_group_msg_expired(&legacy, &group, 100, 100 + ttl));
        assert!(!is_group_msg_expired(&legacy, &group, 100, 100 + ttl - 1));
    }

    #[test]
    fn claim_queue_dedups_bounds_and_roundtrips() {
        let mut d = AppData::new();
        let f = social::Claim::Follow("a".repeat(64), "v".into());
        queue_claims(&mut d, vec![f.clone(), f.clone(), social::Claim::Notice("k".into(), "x".repeat(9000))]);
        // 重複は 1 件に、長すぎる名乗りは入れない。
        assert_eq!(d.pending_claims.len(), 1);
        // フォロー → 解除 → 再フォロー: 同じアカウントについては最後のものだけが残る。
        let u = social::Claim::Unfollow("a".repeat(64), "v".into());
        queue_claims(&mut d, vec![u.clone()]);
        assert!(d.pending_claims == vec![u.clone()]);
        queue_claims(&mut d, vec![f.clone()]);
        assert!(d.pending_claims == vec![f.clone()]);
        // 上限を超えたら古いものから捨てる。
        queue_claims(
            &mut d,
            (0..MAX_PENDING_CLAIMS).map(|i| social::Claim::Unfollow(i.to_string(), "v".into())).collect(),
        );
        assert_eq!(d.pending_claims.len(), MAX_PENDING_CLAIMS);
        assert!(!d.pending_claims.contains(&f));
        // Vault の CBOR を往復しても同じ。
        let v = Value::map(encode(&d));
        let mut out = AppData::new();
        decode(&v, &mut out);
        assert!(out.pending_claims == d.pending_claims);
    }

    /// post key がフォロー中の著者を名乗るだけでは信頼しない。送信端末の鍵が
    /// そのアカウントの端末でなければ、偽の通知はフォロー外と同じ枠に入る。
    #[test]
    fn claim_queue_trust_requires_sender_device_key() {
        let mut d = AppData::new();
        let trusted_author = "77".repeat(32);
        d.contacts.push(Contact {
            account_hex: trusted_author.clone(),
            display_name: "知人".into(),
            devices: vec![crate::engine::ContactDevice {
                device_id_hex: "dd".repeat(16),
                vk_hex: "real-device-key".into(),
            }],
            bio: String::new(),
            avatar: String::new(),
            follow: true,
            verified_fp: String::new(),
            profile_version: 0,
        });
        // 本物の端末鍵からの通知は信頼され、洪水にあっても残る。
        let genuine = social::Claim::Notice(
            social::post_key_str(&trusted_author, &"dd".repeat(16), 1, &"ee".repeat(32)),
            "real-device-key".into(),
        );
        queue_claims(&mut d, vec![genuine.clone()]);
        // フォロー中の著者を名乗りながら、知らない端末鍵で送る偽の通知の洪水。
        // 名乗りだけでは信頼されないので著者ごとの枠(少数)に絞られる。
        queue_claims(
            &mut d,
            (1..40)
                .map(|seq| {
                    social::Claim::Notice(
                        social::post_key_str(&trusted_author, &"dd".repeat(16), seq, &"ee".repeat(32)),
                        "attacker-key".into(),
                    )
                })
                .collect(),
        );
        let fake_count = d
            .pending_claims
            .iter()
            .filter(|c| matches!(c, social::Claim::Notice(_, vk) if vk == "attacker-key"))
            .count();
        assert_eq!(
            fake_count, MAX_PENDING_NOTICES_PER_AUTHOR,
            "名乗りだけの偽通知は信頼の枠を逃げられない"
        );
        assert!(d.pending_claims.contains(&genuine));
        // 知らない端末でも、連絡先に登録された鍵なら信頼される(新しい端末は
        // 確かめる段階で端末リストを取り直して正当に処理される)。
        assert!(pending_notice_trusted(
            &[(trusted_author.clone(), "real-device-key".to_string())]
                .into_iter()
                .collect(),
            &genuine
        ));
        assert!(!pending_notice_trusted(
            &[(trusted_author.clone(), "real-device-key".to_string())]
                .into_iter()
                .collect(),
            &social::Claim::Notice(
                social::post_key_str(&trusted_author, &"dd".repeat(16), 2, &"ee".repeat(32)),
                "attacker-key".into(),
            )
        ));
    }

    #[test]
    fn claim_queue_notice_flood_does_not_evict_protected_lanes() {
        let mut d = AppData::new();
        let trusted_author = "77".repeat(32);
        // 信頼は送信端末の検証鍵で決まる。連絡先の端末として "v" を登録しておく。
        d.contacts.push(Contact {
            account_hex: trusted_author.clone(),
            display_name: "知人".into(),
            devices: vec![crate::engine::ContactDevice {
                device_id_hex: "dd".repeat(16),
                vk_hex: "v".into(),
            }],
            bio: String::new(),
            avatar: String::new(),
            follow: true,
            verified_fp: String::new(),
            profile_version: 0,
        });
        let trusted_notice = social::Claim::Notice(
            social::post_key_str(&trusted_author, &"dd".repeat(16), 1, &"ee".repeat(32)),
            "v".into(),
        );
        let follow = social::Claim::Follow("88".repeat(32), "v".into());
        queue_claims(&mut d, vec![trusted_notice.clone(), follow.clone()]);
        // フォロー外の同じ著者の洪水は少数に絞る。
        let one = "99".repeat(32);
        queue_claims(
            &mut d,
            (1..40)
                .map(|seq| {
                    social::Claim::Notice(
                        social::post_key_str(&one, &"dd".repeat(16), seq, &"ee".repeat(32)),
                        "v".into(),
                    )
                })
                .collect(),
        );
        let one_count = d
            .pending_claims
            .iter()
            .filter(|c| {
                matches!(c, social::Claim::Notice(key, _)
                    if social::parse_post_key(key).is_some_and(|k| hex_encode(&k.author) == one))
            })
            .count();
        assert_eq!(one_count, MAX_PENDING_NOTICES_PER_AUTHOR);
        // 未知の著者を増やした洪水でも、フォロー中の通知とフォロー/DM/招待のレーンは残る。
        queue_claims(
            &mut d,
            (0..100usize)
                .map(|i| {
                    let author = format!("{:064x}", 0x9000 + i);
                    social::Claim::Notice(
                        social::post_key_str(&author, &"dd".repeat(16), 1, &"ee".repeat(32)),
                        "v".into(),
                    )
                })
                .collect(),
        );
        assert!(d.pending_claims.contains(&trusted_notice));
        assert!(d.pending_claims.contains(&follow));
        queue_claims(
            &mut d,
            (0..200usize)
                .map(|i| social::Claim::Unfollow(format!("{:064x}", 0xa000 + i), "v".into()))
                .collect(),
        );
        assert!(
            d.pending_claims.contains(&trusted_notice),
            "反応以外の洪水でも確かめたい反応のレーンは残る"
        );
        let unknown = d
            .pending_claims
            .iter()
            .filter(|c| {
                pending_notice_vk(c)
                    .is_some_and(|author| author != trusted_author)
            })
            .count();
        assert!(unknown <= MAX_PENDING_UNKNOWN_NOTICES);
    }

    fn key(author: &str, seq: u64) -> String {
        social::post_key_str(author, &"dd".repeat(16), seq, &"ee".repeat(32))
    }

    #[test]
    fn pending_posts_bounded_and_roundtrip() {
        let me = "11".repeat(32);
        let mut d = AppData::new();
        let p = |seq: u64, n: usize| PendingPost {
            key: key(&me, seq),
            bytes: vec![7; n],
            targets: vec!["22".repeat(32)],
            at: 1000 + seq,
            placed: seq.is_multiple_of(2),
        };
        queue_pending_post(&mut d, p(1, 10));
        queue_pending_post(&mut d, p(1, 10)); // 同じ投稿は 1 件
        queue_pending_post(&mut d, p(2, MAX_PENDING_POST_BYTES + 1)); // 大きすぎるものは入れない
        assert_eq!(d.pending_posts.len(), 1);
        for s in 10..10 + MAX_PENDING_POSTS as u64 {
            queue_pending_post(&mut d, p(s, 1));
        }
        assert_eq!(d.pending_posts.len(), MAX_PENDING_POSTS);
        assert!(d.pending_posts.iter().all(|x| x.key != key(&me, 1)));
        let v = Value::map(encode(&d));
        let mut out = AppData::new();
        decode(&v, &mut out);
        assert_eq!(out.pending_posts.len(), MAX_PENDING_POSTS);
        assert_eq!(out.pending_posts[0].key, d.pending_posts[0].key);
        assert_eq!(out.pending_posts[0].bytes, d.pending_posts[0].bytes);
        assert_eq!(out.pending_posts[0].targets, d.pending_posts[0].targets);
        for (a, b) in out.pending_posts.iter().zip(&d.pending_posts) {
            assert_eq!((a.at, a.placed), (b.at, b.placed));
        }
    }

    #[test]
    fn muted_words_include_poll_options() {
        let me = "11".repeat(32);
        let author = "22".repeat(32);
        let mut d = AppData::new();
        d.muted_words = vec!["ネタバレ".into()];
        let mut p = CachedPost {
            id: "ee".repeat(32),
            author_hex: author,
            device_hex: "dd".repeat(16),
            body: "本文には無い".into(),
            at: 1,
            created_at: 1,
            key_seq: 1,
            device_sequence: 0,
            refs: Vec::new(),
            cw: None,
            poll: Some(kamelio_core::objects::Poll {
                options: vec!["見た".into(), "ネタバレ注意".into()],
                end: 100,
                multi: false,
            }),
            poll_known: true,
        };
        assert!(is_muted(&d, &p, &me));
        p.poll = Some(kamelio_core::objects::Poll {
            options: vec!["甲".into(), "乙".into()],
            end: 100,
            multi: false,
        });
        assert!(!is_muted(&d, &p, &me));
    }

    #[test]
    fn own_deletions_are_recorded_from_synced_posts() {
        let me = "11".repeat(32);
        let other = "22".repeat(32);
        let mut d = AppData::new();
        let post = |author: &str, refs: Vec<String>| CachedPost {
            id: "p".into(),
            author_hex: author.into(),
            device_hex: "dd".repeat(16),
            body: String::new(),
            at: 1,
            created_at: 1,
            key_seq: 9,
            device_sequence: 8,
            refs,
            cw: None,
            poll: None,
            poll_known: true,
        };
        let posts = vec![
            // 別の端末の自分の削除は記録する。
            post(&me, vec![format!("{}{}", social::REF_DELETE, key(&me, 3))]),
            // 他人の削除・自分のでない投稿を指す削除は記録しない。
            post(&other, vec![format!("{}{}", social::REF_DELETE, key(&other, 3))]),
            post(&me, vec![format!("{}{}", social::REF_DELETE, key(&other, 4))]),
        ];
        assert!(record_own_deletions(&mut d, &me, &posts));
        assert_eq!(d.deleted_posts, vec![key(&me, 3)]);
        // 2 回目は増えない。
        assert!(!record_own_deletions(&mut d, &me, &posts));
    }

    #[test]
    fn identity_cache_is_scoped_by_viewer_and_forgets_only_that_viewer() {
        let viewer_a = "aa".repeat(32);
        let viewer_b = "bb".repeat(32);
        let target = "cc".repeat(32);
        let missing = "dd".repeat(32);
        remember_identity(&viewer_a, &target, "Alice", "avatar-a");
        remember_identity(&viewer_b, &target, "Bob", "avatar-b");
        assert_eq!(
            cached_identity(&viewer_a, &target),
            Some(("Alice".to_string(), "avatar-a".to_string()))
        );
        assert_eq!(
            cached_identity(&viewer_b, &target),
            Some(("Bob".to_string(), "avatar-b".to_string()))
        );

        remember_name_miss(&viewer_a, &missing);
        assert!(!needs_name_lookup(&viewer_a, &missing));
        assert!(needs_name_lookup(&viewer_b, &missing));

        forget_identities(&viewer_a);
        assert_eq!(cached_identity(&viewer_a, &target), None);
        assert!(needs_name_lookup(&viewer_a, &missing));
        assert_eq!(
            cached_identity(&viewer_b, &target),
            Some(("Bob".to_string(), "avatar-b".to_string()))
        );
        forget_identities(&viewer_b);
    }
    /// 1 台の端末が多数の架空の著者を名乗っても、未信頼の通知は送信端末の鍵ごとの
    /// 枠に絞られる。名乗りの著者で数えると、1 台で未知通知の枠を全部占められた。
    #[test]
    fn untrusted_notice_cap_is_per_sender_key_not_claimed_author() {
        let mut d = AppData::new();
        // 1 台の攻撃端末("attacker-key")が 64 件の異なる著者を名乗る通知を送る。
        queue_claims(
            &mut d,
            (0..64u32)
                .map(|i| {
                    social::Claim::Notice(
                        social::post_key_str(&format!("{:064x}", i + 1), &"dd".repeat(16), 1, &"ee".repeat(32)),
                        "attacker-key".into(),
                    )
                })
                .collect(),
        );
        let count = d
            .pending_claims
            .iter()
            .filter(|c| matches!(c, social::Claim::Notice(_, vk) if vk == "attacker-key"))
            .count();
        assert_eq!(
            count, MAX_PENDING_NOTICES_PER_AUTHOR,
            "1 台の端末は著者をいくつ名乗っても端末ごとの枠に絞られる: {count}"
        );
        // 別の端末からの未知の通知は残る(同じ著者を名乗っても端末が違えば別の枠)。
        let other = social::Claim::Notice(
            social::post_key_str(&format!("{:064x}", 1), &"dd".repeat(16), 9, &"ee".repeat(32)),
            "other-key".into(),
        );
        queue_claims(&mut d, vec![other.clone()]);
        assert!(d.pending_claims.contains(&other), "別端末の通知は追い出されない");
    }

}
