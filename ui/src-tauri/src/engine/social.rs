// 公開投稿の拡張(返信・リポスト・いいね・ブックマーク・添付)、通知、
// ユーザーページ、検索、自分のプロフィール。
//
// 返信・リポスト・いいねは、署名つき公開投稿(§19.2)の参照欄(attachment_refs)に
// 種類つきの参照として載せる。投稿の形式もノードも変えないので、旧クライアントは
// 参照を無視して本文だけを表示する。いいね・リポストも自分のハッシュ連鎖に入る
// 1 件の投稿で、取り消しは取り消しの投稿を足して表す(連鎖は書き換えられないため)。
//
// 参照の形式(投稿キーは `<著者>.<端末>.<キー連番>.<投稿 ID>`、16 進・10 進):
//   re:<投稿キー>   返信先            rp:<投稿キー>   リポスト
//   ur:<投稿キー>   リポストの取り消し  lk:<投稿キー>   いいね
//   ul:<投稿キー>   いいねの取り消し   att:<添付参照>  画像(media.rs)
//
// 中央の索引が無いので、数が見えるのは自分がフォローしているアカウントの反応だけ。

use super::*;
use kamelio_core::objects::{PublicPost, SignedObject};
use std::collections::{HashMap, HashSet};

pub(crate) const REF_REPLY: &str = "re:";
pub(crate) const REF_REPOST: &str = "rp:";
pub(crate) const REF_UNREPOST: &str = "ur:";
pub(crate) const REF_LIKE: &str = "lk:";
pub(crate) const REF_UNLIKE: &str = "ul:";
pub(crate) const REF_ATT: &str = "att:";
/// 1 件の投稿から読む参照の数の上限(相手由来なので有界にする)。
const MAX_REFS: usize = 8;
const MAX_REF_LEN: usize = 600;
/// 投稿本文の上限(バイト)。
const MAX_POST_BYTES: usize = 4096;
/// 手元に一時保持する、ネットワークから直接取った投稿(ユーザーページ・返信先など)。
const MAX_FOREIGN_POSTS: usize = 500;
/// ユーザーページで 1 端末から取る投稿の数。
const USER_PAGE_POSTS: usize = 20;

// ---------------------------------------------------------------------------
// 投稿キー・参照
// ---------------------------------------------------------------------------

pub(crate) fn post_key_str(
    author_hex: &str,
    device_hex: &str,
    key_seq: u64,
    id_hex: &str,
) -> String {
    format!("{author_hex}.{device_hex}.{key_seq}.{id_hex}")
}

pub(crate) fn cached_key(p: &CachedPost) -> String {
    post_key_str(&p.author_hex, &p.device_hex, p.key_seq, &p.id)
}

pub(crate) struct PostKey {
    pub author: AccountId,
    pub device: [u8; 16],
    pub key_seq: u64,
    pub post_id: [u8; 32],
}

pub(crate) fn parse_post_key(s: &str) -> Option<PostKey> {
    let mut it = s.split('.');
    let author = hex_to_account(it.next()?)?;
    let dv = hex_decode(it.next()?)?;
    let device: [u8; 16] = dv.as_slice().try_into().ok()?;
    let seq_text = it.next()?;
    if seq_text.is_empty() || seq_text.len() > 20 || !seq_text.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let key_seq: u64 = seq_text.parse().ok()?;
    let post_id = hex_to_32(it.next()?)?;
    if it.next().is_some() {
        return None;
    }
    Some(PostKey {
        author,
        device,
        key_seq,
        post_id,
    })
}

fn valid_ref(r: &str) -> bool {
    if r.len() > MAX_REF_LEN {
        return false;
    }
    if let Some(rest) = r.strip_prefix(REF_ATT) {
        return media::parse_ref(rest).is_some();
    }
    [REF_REPLY, REF_REPOST, REF_UNREPOST, REF_LIKE, REF_UNLIKE]
        .iter()
        .any(|p| {
            r.strip_prefix(p)
                .is_some_and(|rest| parse_post_key(rest).is_some())
        })
}

/// 相手由来の参照を検査して残す(形式違い・過大なものは捨てる。小文字に揃える)。
pub(crate) fn sanitize_refs(refs: &[String]) -> Vec<String> {
    refs.iter()
        .take(MAX_REFS * 2)
        .filter(|r| valid_ref(r))
        .take(MAX_REFS)
        .map(|r| {
            // 添付参照(MIME を含む)以外は 16 進の大文字小文字を揃える。
            if r.starts_with(REF_ATT) {
                r.clone()
            } else {
                r.to_ascii_lowercase()
            }
        })
        .collect()
}

fn ref_target<'a>(refs: &'a [String], prefix: &str) -> Option<&'a str> {
    refs.iter().find_map(|r| r.strip_prefix(prefix))
}

pub(crate) fn atts_of(refs: &[String]) -> Vec<String> {
    refs.iter()
        .filter_map(|r| r.strip_prefix(REF_ATT))
        .map(str::to_string)
        .collect()
}

/// 画面に出さない投稿(いいね・取り消しだけの投稿)。
fn is_reaction_only(p: &CachedPost) -> bool {
    p.body.trim().is_empty()
        && atts_of(&p.refs).is_empty()
        && ref_target(&p.refs, REF_REPOST).is_none()
        && ref_target(&p.refs, REF_REPLY).is_none()
}

// ---------------------------------------------------------------------------
// アプリのメタ情報(DM の MessageContent.app)
// ---------------------------------------------------------------------------

#[derive(Default)]
pub(crate) struct AppMeta {
    /// 添付の参照。
    pub atts: Vec<String>,
    /// 自分の別端末への同期: この会話相手(16 進)に自分が送ったメッセージの写し。
    pub sync_peer: Option<String>,
    /// グループからの退出の通知(グループ ID、16 進)。作成者に送る。
    pub group_leave: Option<String>,
    /// フォローの通知(フォローした側のアカウント、16 進)。受信側は送信端末がこの
    /// アカウントの端末リストに載っているかを確かめてから通知にする(名乗りは信用しない)。
    pub follow: Option<String>,
}

impl AppMeta {
    pub fn is_empty(&self) -> bool {
        self.atts.is_empty() && self.sync_peer.is_none() && self.group_leave.is_none() && self.follow.is_none()
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        use kamelio_cbor::Value;
        if self.is_empty() {
            return None;
        }
        let mut fields = vec![("v", Value::Uint(1))];
        if !self.atts.is_empty() {
            fields.push(("att", texts(&self.atts)));
        }
        if let Some(p) = &self.sync_peer {
            fields.push(("sync", Value::text(p.clone())));
        }
        if let Some(g) = &self.group_leave {
            fields.push(("gl", Value::text(g.clone())));
        }
        if let Some(f) = &self.follow {
            fields.push(("fo", Value::text(f.clone())));
        }
        kamelio_cbor::encode(&Value::map(fields)).ok()
    }

    /// 相手由来のバイト列なので寛容に読み、形式違いの欄は捨てる。
    pub fn decode(b: &[u8]) -> AppMeta {
        let Ok(v) = kamelio_cbor::decode(b) else {
            return AppMeta::default();
        };
        if v.get_uint("v") != Some(1) {
            return AppMeta::default();
        }
        let atts = ad_texts(&v, "att")
            .into_iter()
            .filter(|a| media::parse_ref(a).is_some())
            .take(MAX_ATTS_PER_ITEM)
            .collect();
        AppMeta {
            atts,
            sync_peer: v
                .get_text("sync")
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| hex_to_account(s).is_some()),
            group_leave: v
                .get_text("gl")
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| hex_to_32(s).is_some()),
            follow: v
                .get_text("fo")
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| hex_to_account(s).is_some()),
        }
    }
}

// ---------------------------------------------------------------------------
// 表示用の投稿
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
pub struct PostInfo {
    pub id: String,
    pub key: String,
    pub author: String,
    pub author_name: String,
    pub author_avatar: String,
    pub body: String,
    pub at: u64,
    pub from_me: bool,
    pub atts: Vec<String>,
    pub reply_to: Option<String>,
    pub repost_of: Option<String>,
    pub like_count: usize,
    pub reply_count: usize,
    pub repost_count: usize,
    pub liked: bool,
    pub reposted: bool,
    pub bookmarked: bool,
    pub verified: bool,
}

/// 連絡先の相互検証が今の鍵で有効か。
pub(crate) fn contact_verified(c: &Contact) -> bool {
    !c.verified_fp.is_empty()
        && c.devices
            .first()
            .and_then(|dev| vk_fingerprint_hex(&dev.vk_hex))
            .is_some_and(|fp| fp == c.verified_fp)
}

/// 表示名・アバター・検証済みか。
pub(crate) fn identity_of(d: &AppData, hex: &str, self_hex: &str) -> (String, String, bool) {
    if hex == self_hex {
        let name = if d.profile_name.is_empty() {
            "あなた".to_string()
        } else {
            d.profile_name.clone()
        };
        return (name, d.profile_avatar.clone(), false);
    }
    match d.contacts.iter().find(|c| c.account_hex == hex) {
        Some(c) => (
            c.display_name.clone(),
            c.avatar.clone(),
            contact_verified(c),
        ),
        None => (
            format!("{}…", &hex[..8.min(hex.len())]),
            String::new(),
            false,
        ),
    }
}

/// フォロー中のアカウントの反応の集計(自分の反応は my_likes / my_reposts が正本)。
pub(crate) struct Agg {
    likes: HashMap<String, usize>,
    replies: HashMap<String, usize>,
    reposts: HashMap<String, usize>,
    /// 表示するリポスト投稿(各リポスト者・対象ごとに、最後の操作がリポストのもの)。
    shown_reposts: HashSet<String>,
}

pub(crate) fn aggregate(d: &AppData, self_hex: &str) -> Agg {
    type Ord2 = (u64, u64);
    let mut like: HashMap<(&str, &str), (Ord2, bool)> = HashMap::new();
    let mut rep: HashMap<(&str, &str), (Ord2, bool, &str)> = HashMap::new();
    let mut replies: HashMap<String, usize> = HashMap::new();
    for p in &d.timeline {
        if d.blocked.contains(&p.author_hex) {
            continue;
        }
        let ord = (p.at, p.key_seq);
        for r in &p.refs {
            if let Some(t) = r.strip_prefix(REF_LIKE) {
                let e = like
                    .entry((p.author_hex.as_str(), t))
                    .or_insert((ord, true));
                if ord >= e.0 {
                    *e = (ord, true);
                }
            } else if let Some(t) = r.strip_prefix(REF_UNLIKE) {
                let e = like
                    .entry((p.author_hex.as_str(), t))
                    .or_insert((ord, false));
                if ord >= e.0 {
                    *e = (ord, false);
                }
            } else if let Some(t) = r.strip_prefix(REF_REPOST) {
                let e = rep
                    .entry((p.author_hex.as_str(), t))
                    .or_insert((ord, true, p.id.as_str()));
                if ord >= e.0 {
                    *e = (ord, true, p.id.as_str());
                }
            } else if let Some(t) = r.strip_prefix(REF_UNREPOST) {
                let e = rep
                    .entry((p.author_hex.as_str(), t))
                    .or_insert((ord, false, ""));
                if ord >= e.0 {
                    *e = (ord, false, "");
                }
            } else if let Some(t) = r.strip_prefix(REF_REPLY) {
                *replies.entry(t.to_string()).or_default() += 1;
            }
        }
    }
    let mut likes: HashMap<String, usize> = HashMap::new();
    for ((actor, t), (_, on)) in &like {
        if *on && *actor != self_hex {
            *likes.entry((*t).to_string()).or_default() += 1;
        }
    }
    let mut reposts: HashMap<String, usize> = HashMap::new();
    let mut shown_reposts = HashSet::new();
    for ((actor, t), (_, on, pid)) in &rep {
        let active = if *actor == self_hex {
            d.my_reposts.iter().any(|k| k == t)
        } else {
            *on
        };
        if !active {
            continue;
        }
        if *actor != self_hex {
            *reposts.entry((*t).to_string()).or_default() += 1;
        }
        if !pid.is_empty() {
            shown_reposts.insert((*pid).to_string());
        }
    }
    Agg {
        likes,
        replies,
        reposts,
        shown_reposts,
    }
}

pub(crate) fn post_info(d: &AppData, p: &CachedPost, self_hex: &str, agg: &Agg) -> PostInfo {
    let key = cached_key(p);
    let (name, avatar, verified) = identity_of(d, &p.author_hex, self_hex);
    let liked = d.my_likes.contains(&key);
    let reposted = d.my_reposts.contains(&key);
    PostInfo {
        id: p.id.clone(),
        key: key.clone(),
        author: p.author_hex.clone(),
        author_name: name,
        author_avatar: avatar,
        body: p.body.clone(),
        at: p.at,
        from_me: p.author_hex == self_hex,
        atts: atts_of(&p.refs),
        reply_to: ref_target(&p.refs, REF_REPLY).map(str::to_string),
        repost_of: ref_target(&p.refs, REF_REPOST).map(str::to_string),
        like_count: agg.likes.get(&key).copied().unwrap_or(0) + liked as usize,
        reply_count: agg.replies.get(&key).copied().unwrap_or(0),
        repost_count: agg.reposts.get(&key).copied().unwrap_or(0) + reposted as usize,
        liked,
        reposted,
        bookmarked: d.bookmarks.iter().any(|b| b.key == key),
        verified,
    }
}

/// 投稿を一覧に出すか(反応だけの投稿・取り消されたリポストは出さない)。
fn displayable(p: &CachedPost, agg: &Agg) -> bool {
    if is_reaction_only(p) {
        return false;
    }
    // 本文の無いリポストは、まだ有効なものだけ。
    if p.body.trim().is_empty()
        && atts_of(&p.refs).is_empty()
        && ref_target(&p.refs, REF_REPOST).is_some()
    {
        return agg.shown_reposts.contains(&p.id);
    }
    true
}

/// ホームのタイムライン(フォロー中と自分、ブロックを除く、新しい順)。
pub(crate) fn timeline_view(state: &AppState, self_hex: &str) -> Result<Vec<PostInfo>, String> {
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, self_hex);
    let following: HashSet<&str> = d
        .contacts
        .iter()
        .filter(|c| c.follow)
        .map(|c| c.account_hex.as_str())
        .collect();
    let mut out: Vec<PostInfo> = d
        .timeline
        .iter()
        .filter(|p| !d.blocked.contains(&p.author_hex))
        .filter(|p| p.author_hex == self_hex || following.contains(p.author_hex.as_str()))
        .filter(|p| displayable(p, &agg))
        .map(|p| post_info(&d, p, self_hex, &agg))
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    out.truncate(200);
    Ok(out)
}

/// 自分の投稿だけ(プロフィール画面)。
#[tauri::command(async)]
pub fn my_posts(state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    let mut out: Vec<PostInfo> = d
        .timeline
        .iter()
        .filter(|p| p.author_hex == self_hex && displayable(p, &agg))
        .map(|p| post_info(&d, p, &self_hex, &agg))
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    Ok(out)
}

/// 自分がいいねした投稿(手元にあるものだけ)。
#[tauri::command(async)]
pub fn liked_posts(state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
    let mut out = Vec::new();
    for k in &d.my_likes {
        if let Some(p) = find_cached(&d, &foreign, k) {
            out.push(post_info(&d, &p, &self_hex, &agg));
        }
    }
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    Ok(out)
}

fn find_cached(
    d: &AppData,
    foreign: &std::collections::VecDeque<CachedPost>,
    key: &str,
) -> Option<CachedPost> {
    let k = parse_post_key(key)?;
    let id = hex_encode(&k.post_id);
    let author = hex_encode(&k.author);
    d.timeline
        .iter()
        .chain(foreign.iter())
        .find(|p| p.id == id && p.author_hex == author)
        .cloned()
        .or_else(|| {
            d.bookmarks
                .iter()
                .find(|b| b.key == key)
                .map(|b| CachedPost {
                    id,
                    author_hex: author,
                    device_hex: hex_encode(&k.device),
                    body: b.body.clone(),
                    at: b.at,
                    key_seq: k.key_seq,
                    refs: b.atts.iter().map(|a| format!("{REF_ATT}{a}")).collect(),
                })
        })
}

fn remember_foreign(state: &AppState, posts: &[CachedPost]) {
    if let Ok(mut f) = state.foreign_posts.lock() {
        for p in posts {
            if !f
                .iter()
                .any(|x| x.id == p.id && x.author_hex == p.author_hex)
            {
                f.push_back(p.clone());
            }
        }
        while f.len() > MAX_FOREIGN_POSTS {
            f.pop_front();
        }
    }
}

// ---------------------------------------------------------------------------
// 投稿の発行
// ---------------------------------------------------------------------------

/// 投稿を発行する(参照つき)。永続化規律: 連鎖の更新と手元のキャッシュへの追加 →
/// Vault 永続化 → 配布。配布に失敗しても投稿は確定している(後で期限延長が置き直す)。
#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn publish_post_core(
    state: &AppState,
    body: &str,
    refs: Vec<String>,
) -> Result<CachedPost, String> {
    publish_post_with(state, body, refs, None)
}

/// 確定した投稿を 1 つのノードに置くための値。
#[derive(Clone)]
struct PostDistribution {
    account: AccountId,
    device: [u8; 16],
    seq: u64,
    bytes: Vec<u8>,
    expires: u64,
}

/// 並行して各ノードに置き、置けたノードの数を返す(ブラウザ版は逐次)。
fn distribute_to(state: &AppState, nodes: &[String], job: &PostDistribution) -> usize {
    let one = |addr: &String| -> bool {
        connect_node(state, addr)
            .ok()
            .map(|mut conn| {
                Client::distribute_post(&mut conn, &job.account, &job.device, job.seq, &job.bytes, job.expires)
                    .is_ok()
            })
            .unwrap_or(false)
    };
    #[cfg(kamelio_web)]
    {
        nodes.iter().filter(|a| one(a)).count()
    }
    #[cfg(not(kamelio_web))]
    {
        std::thread::scope(|s| {
            let handles: Vec<_> = nodes.iter().map(|a| s.spawn(move || one(a))).collect();
            handles.into_iter().map(|h| h.join().unwrap_or(false)).filter(|ok| *ok).count()
        })
    }
}

/// 投稿を確定(永続化)してから配布する。
///
/// 配布は直通で届くノードへ並行して行い、1 つでも置けたらすぐ返す。Tor 経由のノード
/// (.onion・strict モード)は準備と接続に数十秒〜数分かかることがあるので、`app` が
/// あれば裏で続ける(以前は全ノードを 1 つずつ待っていたため、投稿ボタンを押してから
/// 長く待たされた — 2026-12-07)。直通で 1 つも置けなかったときだけ Tor の分を待つ。
/// 置けなかった分も自分の投稿の定期的な置き直し(`republish_maybe`)で後から届く。
pub(crate) fn publish_post_with(
    state: &AppState,
    body: &str,
    refs: Vec<String>,
    app: Option<&tauri::AppHandle>,
) -> Result<CachedPost, String> {
    let own = own_node_addrs(state);
    let (nodes, revoked) = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| (effective_nodes(&d, &own), d.device_revoked))?;
    if revoked {
        return Err("device revoked".into());
    }
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let visibility = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| listed_visibility(&d, &refs))?;
    let now = now();
    let (post_bytes, cached, account, device, seq) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let (bytes, cached, account, device, seq) = with_client(state, |c| {
            let bytes = c
                .publish_post_with_refs(body, visibility, refs.clone(), now)
                .map_err(|_| "post build failed".to_string())?;
            // キーは確定後の連番(= この投稿の device_sequence + 1)。既に公開済みの
            // 投稿と衝突しないよう、この取り決めは変えないこと(refresh_own_posts 参照)。
            let seq = c.feed_sequence().0;
            let obj = SignedObject::<PublicPost>::decode_envelope(&bytes)
                .map_err(|_| "post decode failed".to_string())?;
            let account = c.account().account_id();
            let device = c.account().device().device_id();
            let cached = CachedPost {
                id: hex_encode(&obj.payload.post_id),
                author_hex: hex_encode(&account),
                device_hex: hex_encode(&device),
                body: body.to_string(),
                at: now,
                key_seq: seq,
                refs: refs.clone(),
            };
            Ok((bytes, cached, account, device, seq))
        })?;
        with_app_data(state, |d| {
            d.timeline.insert(0, cached.clone());
            d.timeline.truncate(MAX_TIMELINE_CACHE);
            media::remember_own_attachments(d, &atts_of(&refs));
        })?;
        // 連鎖状態を先に永続化する。失敗したら配布しない。
        crate::persist_vault_locked(state)?;
        (bytes, cached, account, device, seq)
    };
    let job = PostDistribution {
        account,
        device,
        seq,
        bytes: post_bytes,
        expires: now + 30 * 86400,
    };
    let (via_tor, direct): (Vec<String>, Vec<String>) =
        nodes.into_iter().partition(|a| routes_via_tor(state, a));
    let mut distributed = distribute_to(state, &direct, &job);
    if !via_tor.is_empty() {
        match app {
            Some(app) if distributed > 0 => {
                let app = app.clone();
                let job = job.clone();
                crate::platform::spawn("kamelio-post-tor", move || {
                    use tauri::Manager;
                    let state = app.state::<AppState>();
                    let _ = distribute_to(&state, &via_tor, &job);
                });
            }
            _ => distributed += distribute_to(state, &via_tor, &job),
        }
    }
    if distributed == 0 {
        return Err("投稿は保存しましたが、どのノードにも配布できませんでした".into());
    }
    Ok(cached)
}

/// 公開投稿(返信・添付つき)。
#[tauri::command(async)]
pub fn publish_post_cmd(
    content: String,
    attachments: Option<Vec<String>>,
    reply_to: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<PostInfo, String> {
    let body = content.trim();
    let atts = attachments.unwrap_or_default();
    if body.is_empty() && atts.is_empty() {
        return Err("empty post".into());
    }
    if body.len() > MAX_POST_BYTES {
        return Err("post too long".into());
    }
    if atts.len() > MAX_ATTS_PER_ITEM || atts.iter().any(|a| media::parse_ref(a).is_none()) {
        return Err("bad attachment".into());
    }
    let mut refs: Vec<String> = Vec::new();
    if let Some(r) = reply_to.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
        parse_post_key(r).ok_or("bad post key")?;
        refs.push(format!("{REF_REPLY}{}", r.to_ascii_lowercase()));
    }
    refs.extend(atts.iter().map(|a| format!("{REF_ATT}{a}")));
    let cached = publish_post_with(&state, body, refs, Some(&app))?;
    let self_hex = cached.author_hex.clone();
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(post_info(&d, &cached, &self_hex, &aggregate(&d, &self_hex)))
}

/// いいね・リポストとその取り消し。`action` は like / unlike / repost / unrepost。
#[tauri::command(async)]
pub fn react_post(
    key: String,
    action: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    react_post_with(&state, key, action, Some(&app))
}

#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn react_post_core(state: &AppState, key: String, action: String) -> Result<(), String> {
    react_post_with(state, key, action, None)
}

fn react_post_with(
    state: &AppState,
    key: String,
    action: String,
    app: Option<&tauri::AppHandle>,
) -> Result<(), String> {
    let key = key.trim().to_ascii_lowercase();
    parse_post_key(&key).ok_or("bad post key")?;
    let (prefix, add): (&str, bool) = match action.as_str() {
        "like" => (REF_LIKE, true),
        "unlike" => (REF_UNLIKE, false),
        "repost" => (REF_REPOST, true),
        "unrepost" => (REF_UNREPOST, false),
        _ => return Err("bad action".into()),
    };
    let is_like = matches!(action.as_str(), "like" | "unlike");
    // 既に同じ状態なら何もしない(連鎖に無駄な投稿を足さない)。
    let already = with_app_data(state, |d| {
        let set = if is_like { &d.my_likes } else { &d.my_reposts };
        set.contains(&key) == add
    })?;
    if already {
        return Ok(());
    }
    // 手元の状態は投稿の確定と一緒に永続化する(publish_post_core の永続化に載る)。
    with_app_data(state, |d| {
        let set = if is_like {
            &mut d.my_likes
        } else {
            &mut d.my_reposts
        };
        set.retain(|k| *k != key);
        if add {
            set.insert(0, key.clone());
            set.truncate(MAX_REACTIONS);
        }
    })?;
    match publish_post_with(state, "", vec![format!("{prefix}{key}")], app) {
        Ok(_) => Ok(()),
        Err(e) if e.contains("配布できません") => Ok(()), // 確定済み(後で置き直される)
        Err(e) => {
            // 確定できなかったので手元の状態を戻す。
            let _ = with_app_data(state, |d| {
                let set = if is_like {
                    &mut d.my_likes
                } else {
                    &mut d.my_reposts
                };
                set.retain(|k| *k != key);
                if !add {
                    set.insert(0, key.clone());
                }
            });
            Err(e)
        }
    }
}

/// ブックマークの切り替え(手元だけ。相手にもノードにも知られない)。戻り値は新しい状態。
#[tauri::command(async)]
pub fn toggle_bookmark(key: String, state: tauri::State<AppState>) -> Result<bool, String> {
    let key = key.trim().to_ascii_lowercase();
    parse_post_key(&key).ok_or("bad post key")?;
    let on = {
        let mut d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        if d.bookmarks.iter().any(|b| b.key == key) {
            d.bookmarks.retain(|b| b.key != key);
            false
        } else {
            let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
            let p = find_cached(&d, &foreign, &key).ok_or("post not found")?;
            drop(foreign);
            d.bookmarks.insert(
                0,
                Bookmark {
                    key: key.clone(),
                    author_hex: p.author_hex.clone(),
                    body: p.body.clone(),
                    at: p.at,
                    atts: atts_of(&p.refs),
                },
            );
            d.bookmarks.truncate(MAX_BOOKMARKS);
            true
        }
    };
    persist_vault(&state)?;
    Ok(on)
}

#[tauri::command(async)]
pub fn list_bookmarks(state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    Ok(d.bookmarks
        .iter()
        .filter_map(|b| find_cached(&d, &foreign, &b.key))
        .map(|p| post_info(&d, &p, &self_hex, &agg))
        .collect())
}

// ---------------------------------------------------------------------------
// 個別の投稿・スレッド・ユーザーページ(ネットワークから直接取る)
// ---------------------------------------------------------------------------

/// 端末リスト(ルート鍵で検証済み)からその端末の検証鍵を得る。
fn device_vk(
    state: &AppState,
    conns: &mut NodeConns,
    account: &AccountId,
) -> Option<kamelio_core::objects::DeviceList> {
    for i in 0..conns.addrs.len() {
        let Some(conn) = conns.get(i) else { continue };
        if let Ok(Some((l, _root))) = with_client(state, |c| {
            c.fetch_device_list_by_account(conn, account)
                .map_err(|_| "discovery failed".to_string())
        }) {
            return Some(l);
        }
    }
    None
}

fn to_cached(key_seq: u64, p: &PublicPost) -> CachedPost {
    CachedPost {
        id: hex_encode(&p.post_id),
        author_hex: hex_encode(&p.author_id),
        device_hex: hex_encode(&p.device_id),
        body: p.content.chars().take(MAX_POST_BYTES).collect(),
        at: p.created_at.min(now().saturating_add(MAX_CLOCK_SKEW_SECS)),
        key_seq,
        refs: sanitize_refs(&p.attachment_refs),
    }
}

/// 1 件の投稿をノードから取って検証する(署名・著者・端末・キー・投稿 ID)。
fn fetch_single_post(state: &AppState, nodes: &[String], k: &PostKey) -> Option<CachedPost> {
    let mut conns = NodeConns::new(state, nodes);
    let list = device_vk(state, &mut conns, &k.author)?;
    if now() >= list.expires_at {
        return None;
    }
    let entry = list.devices.iter().find(|d| d.device_id == k.device)?;
    let vk = HybridVerifyingKey::from_bytes(&entry.verify_key).ok()?;
    let (author, device, post_id) = (k.author, k.device, k.post_id);
    let check = |b: &[u8]| -> Option<SignedObject<PublicPost>> {
        let obj = SignedObject::<PublicPost>::decode_envelope(b).ok()?;
        obj.verify(&vk).ok()?;
        (obj.payload.author_id == author
            && obj.payload.device_id == device
            && obj.payload.post_id == post_id)
            .then_some(obj)
    };
    let key = kamelio_client::social::post_key(&k.author, &k.device, k.key_seq);
    let obj = conns.fetch_post(&key, &check).ok().flatten()?;
    key_matches(k.key_seq, &obj.payload).then(|| to_cached(k.key_seq, &obj.payload))
}

/// 投稿を 1 件得る(手元 → ネットワーク)。
#[tauri::command(async)]
pub fn get_post(key: String, state: tauri::State<AppState>) -> Result<Option<PostInfo>, String> {
    let key = key.trim().to_ascii_lowercase();
    let k = parse_post_key(&key).ok_or("bad post key")?;
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let local = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        if d.blocked.contains(&hex_encode(&k.author)) {
            return Ok(None);
        }
        let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
        find_cached(&d, &foreign, &key)
    };
    let p = match local {
        Some(p) => p,
        None => {
            let own = own_node_addrs(&state);
            let nodes = state
                .app_data
                .lock()
                .map_err(|_| "lock poisoned")
                .map(|d| search_nodes(&d, &own))?;
            match fetch_single_post(&state, &nodes, &k) {
                Some(p) => {
                    remember_foreign(&state, std::slice::from_ref(&p));
                    p
                }
                None => return Ok(None),
            }
        }
    };
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(Some(post_info(
        &d,
        &p,
        &self_hex,
        &aggregate(&d, &self_hex),
    )))
}

/// 投稿への返信(手元に届いているもの = フォロー中のアカウントと自分の返信、それに
/// 「みんなの投稿」に載っている返信)。
///
/// フォローしていない相手の返信は中央の索引が無いので、ノードの「みんなの投稿」の
/// 新しい分から探す(相手が掲載を選んだ返信だけが見つかる)。
#[tauri::command(async)]
pub fn get_replies(key: String, state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    let key = key.trim().to_ascii_lowercase();
    parse_post_key(&key).ok_or("bad post key")?;
    // 失敗(ノードにつながらない・古いノード)しても手元の分は返す。
    let _ = public_timeline_core(&state, None);
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    let mut seen = HashSet::new();
    let mut out: Vec<PostInfo> = d
        .timeline
        .iter()
        .chain(foreign.iter())
        .filter(|p| !d.blocked.contains(&p.author_hex))
        .filter(|p| ref_target(&p.refs, REF_REPLY) == Some(key.as_str()))
        .filter(|p| seen.insert(p.id.clone()))
        .map(|p| post_info(&d, p, &self_hex, &agg))
        .collect();
    out.sort_by_key(|p| p.at);
    Ok(out)
}

#[derive(Serialize)]
pub struct UserView {
    pub account: String,
    pub found: bool,
    pub name: String,
    pub bio: String,
    pub avatar: String,
    pub is_self: bool,
    pub is_contact: bool,
    pub following: bool,
    pub blocked: bool,
    pub verified: bool,
    pub posts: Vec<PostInfo>,
}

/// ユーザーページ: プロフィールと最近の投稿をノードから直接取る(連絡先でなくてもよい)。
#[tauri::command(async)]
pub fn fetch_user(account: String, state: tauri::State<AppState>) -> Result<UserView, String> {
    let (hex, invite_nodes) = parse_invite(&account).ok_or("invalid account id")?;
    let acc = hex_to_account(&hex).ok_or("invalid account id")?;
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let own = own_node_addrs(&state);
    let mut nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| search_nodes(&d, &own))?;
    for n in invite_nodes {
        if !nodes.contains(&n) && !is_own_node(&n, &own) {
            nodes.push(n);
        }
    }
    let blocked = state
        .app_data
        .lock()
        .map(|d| d.blocked.contains(&hex))
        .unwrap_or(false);
    let mut found = false;
    let mut profile: Option<(String, String, String)> = None;
    let mut fetched: Vec<CachedPost> = Vec::new();
    if !nodes.is_empty() && !blocked {
        let mut conns = NodeConns::new(&state, &nodes);
        // プロフィール(ルート鍵で検証)。
        for i in 0..nodes.len() {
            let Some(conn) = conns.get(i) else { continue };
            let Ok(Some(root)) = Client::fetch_root_key(conn, &acc) else {
                continue;
            };
            found = true;
            if let Ok(Some(p)) = Client::fetch_profile_full(conn, &acc, &root) {
                profile = Some((
                    p.display_name.chars().take(MAX_PROFILE_CHARS).collect(),
                    p.bio.chars().take(MAX_PROFILE_CHARS).collect(),
                    p.avatar_ref
                        .filter(|r| media::parse_ref(r).is_some())
                        .unwrap_or_default(),
                ));
                break;
            }
        }
        if let Some(list) = device_vk(&state, &mut conns, &acc).filter(|l| now() < l.expires_at) {
            found = true;
            for dev in list.devices.iter().take(MAX_DEVICES_PER_AUTHOR) {
                let Ok(vk) = HybridVerifyingKey::from_bytes(&dev.verify_key) else {
                    continue;
                };
                let device_id = dev.device_id;
                let prefix = [&acc[..], &device_id[..]].concat();
                let Some(seqs) = conns.list_seqs(&prefix, 0, 4) else {
                    continue;
                };
                let check = |b: &[u8]| -> Option<SignedObject<PublicPost>> {
                    let obj = SignedObject::<PublicPost>::decode_envelope(b).ok()?;
                    obj.verify(&vk).ok()?;
                    (obj.payload.author_id == acc && obj.payload.device_id == device_id)
                        .then_some(obj)
                };
                let mut got = 0usize;
                for (attempts, &k) in seqs.iter().rev().enumerate() {
                    if got >= USER_PAGE_POSTS || attempts >= USER_PAGE_POSTS * 3 {
                        break;
                    }
                    let key = kamelio_client::social::post_key(&acc, &device_id, k);
                    if let Ok(Some(obj)) = conns.fetch_post(&key, &check) {
                        if key_matches(k, &obj.payload) {
                            fetched.push(to_cached(k, &obj.payload));
                            got += 1;
                        }
                    }
                }
            }
        }
    }
    remember_foreign(&state, &fetched);
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    // 手元のキャッシュにある分も合わせる(同期済みの投稿・自分の投稿)。
    let mut seen = HashSet::new();
    let mut posts: Vec<PostInfo> = fetched
        .iter()
        .chain(d.timeline.iter().filter(|p| p.author_hex == hex))
        .filter(|p| seen.insert(p.id.clone()))
        .filter(|p| displayable(p, &agg))
        .map(|p| post_info(&d, p, &self_hex, &agg))
        .collect();
    posts.sort_by_key(|p| std::cmp::Reverse(p.at));
    let contact = d.contacts.iter().find(|c| c.account_hex == hex);
    let (name, bio, avatar) = match (&profile, contact) {
        (Some((n, b, a)), _) => (n.clone(), b.clone(), a.clone()),
        (None, Some(c)) => (c.display_name.clone(), c.bio.clone(), c.avatar.clone()),
        (None, None) if hex == self_hex => (
            d.profile_name.clone(),
            d.profile_bio.clone(),
            d.profile_avatar.clone(),
        ),
        _ => (String::new(), String::new(), String::new()),
    };
    let name = if name.is_empty() {
        format!("{}…", &hex[..8])
    } else {
        name
    };
    Ok(UserView {
        account: hex.clone(),
        found: found || contact.is_some() || hex == self_hex,
        name,
        bio,
        avatar,
        is_self: hex == self_hex,
        is_contact: contact.is_some(),
        following: contact.is_some_and(|c| c.follow),
        blocked: d.blocked.contains(&hex),
        verified: contact.is_some_and(contact_verified),
        posts,
    })
}

// ---------------------------------------------------------------------------
// フォロー
// ---------------------------------------------------------------------------

/// フォロー(連絡先に追加し、タイムラインに表示する)。新しくフォローしたときは相手に知らせる。
#[tauri::command(async)]
pub fn follow_account(
    account: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    follow_and_notify(&app, &state, &account)
}

/// 連絡先に追加(フォローを兼ねる)し、新しくフォローした相手にはフォローの通知を裏で送る。
pub(crate) fn follow_and_notify(app: &tauri::AppHandle, state: &AppState, account: &str) -> Result<(), String> {
    let hex = parse_invite(account).map(|(h, _)| h).ok_or("invalid account id")?;
    let was_following = state
        .app_data
        .lock()
        .map(|d| d.contacts.iter().any(|c| c.account_hex == hex && c.follow))
        .unwrap_or(true);
    add_contact_core(state, account)?;
    if !was_following {
        if let Some(acc) = hex_to_account(&hex) {
            let app = app.clone();
            crate::platform::spawn("kamelio-follow-notice", move || {
                use tauri::Manager;
                let state = app.state::<AppState>();
                let _ = send_follow_notice(&state, &acc);
            });
        }
    }
    Ok(())
}

/// フォローしたことを相手の全端末に伝える(本文の無い E2EE メッセージ。相手以外には
/// 誰がフォローしたかは見えない)。永続化規律: 暗号化 → 永続化 → 預け入れ。
pub(crate) fn send_follow_notice(state: &AppState, account: &AccountId) -> Result<(), String> {
    let own = own_node_addrs(state);
    let (nodes, revoked) = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| (effective_nodes(&d, &own), d.device_revoked))?;
    if revoked || nodes.is_empty() {
        return Ok(());
    }
    let now = now();
    let jobs = discover_peer_devices(state, &nodes, account, now)?;
    let self_hex = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let meta = AppMeta {
        follow: Some(self_hex),
        ..Default::default()
    }
    .encode();
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    with_client(state, |c| {
        bind_job_session_vks(c, &jobs);
        for job in &jobs {
            if let Ok(blob) = c.send_text_with_app(&job.peer, "", meta.clone(), now) {
                prepared.push((job.dests.clone(), blob));
            }
        }
        Ok(())
    })?;
    if prepared.is_empty() {
        return Ok(());
    }
    persist_vault(state)?;
    let expires = now + 30 * 86400;
    for (dests, blob) in &prepared {
        deposit_to_dests(state, dests, blob, expires);
    }
    Ok(())
}

/// 1 回の受信で確かめるフォロー通知の上限(確かめるにはノードへの問い合わせが要る)。
pub(crate) const MAX_FOLLOW_CHECKS: usize = 8;

/// 受け取ったフォロー通知(名乗ったアカウント, 送信端末の検証鍵)を確かめて通知にする。
///
/// 送信端末が、名乗ったアカウントの期限内の端末リストに載っているときだけ通知する
/// (他人の名をかたったフォロー通知を出さない)。表示名はルート鍵で検証したプロフィールから。
pub(crate) fn process_follow_claims(state: &AppState, claims: &[(String, String)]) {
    let own = own_node_addrs(state);
    let Ok(nodes) = state.app_data.lock().map(|d| search_nodes(&d, &own)) else {
        return;
    };
    let mut changed = false;
    for (acc_hex, vk_hex) in claims.iter().take(MAX_FOLLOW_CHECKS) {
        let id = format!("follow:{acc_hex}");
        let skip = state
            .app_data
            .lock()
            .map(|d| d.blocked.contains(acc_hex) || d.notifications.iter().any(|n| n.id == id))
            .unwrap_or(true);
        let Some(acc) = hex_to_account(acc_hex) else { continue };
        if skip || nodes.is_empty() {
            continue;
        }
        let mut conns = NodeConns::new(state, &nodes);
        let Some(list) = device_vk(state, &mut conns, &acc).filter(|l| now() < l.expires_at) else {
            continue;
        };
        if !list.devices.iter().any(|d| hex_encode(&d.verify_key) == *vk_hex) {
            continue;
        }
        let mut name = String::new();
        for i in 0..nodes.len() {
            let Some(conn) = conns.get(i) else { continue };
            let Ok(Some(root)) = Client::fetch_root_key(conn, &acc) else { continue };
            if let Ok(Some(p)) = Client::fetch_profile_full(conn, &acc, &root) {
                name = p.display_name.chars().take(MAX_PROFILE_CHARS).collect();
                break;
            }
        }
        let at = now();
        if with_app_data(state, |d| {
            push_notif(
                d,
                Notif {
                    id: id.clone(),
                    kind: "follow".into(),
                    actor_hex: acc_hex.clone(),
                    post_key: String::new(),
                    // 連絡先でない相手の表示名(一覧では連絡先の名前を優先する)。
                    text: name,
                    at,
                },
            );
        })
        .is_ok()
        {
            changed = true;
        }
    }
    if changed {
        let _ = persist_vault(state);
    }
}

/// フォロー解除(連絡先には残し、DM はできる。タイムラインから外す)。
#[tauri::command(async)]
pub fn unfollow_account(account: String, state: tauri::State<AppState>) -> Result<(), String> {
    let hex = account.trim().to_ascii_lowercase();
    let changed = with_app_data(&state, |d| {
        let mut changed = false;
        for c in d.contacts.iter_mut().filter(|c| c.account_hex == hex) {
            changed |= c.follow;
            c.follow = false;
        }
        changed
    })?;
    if changed {
        persist_vault(&state)?;
    }
    Ok(())
}

/// 連絡先を削除する(会話の履歴は残す。再び追加すれば続きが見える)。
#[tauri::command(async)]
pub fn remove_contact(account: String, state: tauri::State<AppState>) -> Result<(), String> {
    let hex = account.trim().to_ascii_lowercase();
    let changed = with_app_data(&state, |d| {
        let before = d.contacts.len();
        d.contacts.retain(|c| c.account_hex != hex);
        d.contacts.len() != before
    })?;
    if changed {
        persist_vault(&state)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 通知
// ---------------------------------------------------------------------------

pub(crate) fn push_notif(d: &mut AppData, n: Notif) {
    if d.notifications.iter().any(|x| x.id == n.id) {
        return;
    }
    d.notifications.push(n);
    if d.notifications.len() > MAX_NOTIFICATIONS {
        let drop = d.notifications.len() - MAX_NOTIFICATIONS;
        d.notifications.drain(..drop);
    }
}

/// 新しく受理した投稿から、自分の投稿への反応を通知にする。
pub(crate) fn notify_from_posts(d: &mut AppData, self_hex: &str, posts: &[CachedPost]) {
    for p in posts {
        if p.author_hex == self_hex || d.blocked.contains(&p.author_hex) {
            continue;
        }
        let mine = |t: &str| t.split('.').next() == Some(self_hex);
        for r in &p.refs {
            let (kind, target) = if let Some(t) = r.strip_prefix(REF_LIKE) {
                ("like", t)
            } else if let Some(t) = r.strip_prefix(REF_REPLY) {
                ("reply", t)
            } else if let Some(t) = r.strip_prefix(REF_REPOST) {
                ("repost", t)
            } else {
                continue;
            };
            if !mine(target) {
                continue;
            }
            let post_key = if kind == "reply" {
                cached_key(p)
            } else {
                target.to_string()
            };
            push_notif(
                d,
                Notif {
                    id: format!("{kind}:{}", p.id),
                    kind: kind.to_string(),
                    actor_hex: p.author_hex.clone(),
                    post_key,
                    text: p.body.chars().take(140).collect(),
                    // 届いた時刻(未読の判定に使う。投稿時刻だと、遅れて届いた反応が既読扱いになる)。
                    at: now(),
                },
            );
        }
    }
}

#[derive(Serialize)]
pub struct NotifInfo {
    pub id: String,
    pub kind: String,
    pub actor: String,
    pub actor_name: String,
    pub actor_avatar: String,
    pub post_key: String,
    pub text: String,
    pub at: u64,
    pub unread: bool,
}

#[tauri::command(async)]
pub fn list_notifications(state: tauri::State<AppState>) -> Result<Vec<NotifInfo>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let mut out: Vec<NotifInfo> = d
        .notifications
        .iter()
        .filter(|n| !d.blocked.contains(&n.actor_hex))
        .map(|n| {
            let (mut name, avatar, _) = if n.actor_hex.is_empty() {
                (String::new(), String::new(), false)
            } else {
                identity_of(&d, &n.actor_hex, &self_hex)
            };
            if n.kind == "follow"
                && !n.text.is_empty()
                && !d.contacts.iter().any(|c| c.account_hex == n.actor_hex)
            {
                name = n.text.clone();
            }
            NotifInfo {
                id: n.id.clone(),
                kind: n.kind.clone(),
                actor: n.actor_hex.clone(),
                actor_name: name,
                actor_avatar: avatar,
                post_key: n.post_key.clone(),
                text: n.text.clone(),
                at: n.at,
                unread: n.at > d.notif_seen_at,
            }
        })
        .collect();
    out.sort_by_key(|n| std::cmp::Reverse(n.at));
    Ok(out)
}

#[tauri::command(async)]
pub fn mark_notifications_read(state: tauri::State<AppState>) -> Result<(), String> {
    let changed = with_app_data(&state, |d| {
        let latest = d
            .notifications
            .iter()
            .map(|n| n.at)
            .max()
            .unwrap_or(0)
            .max(now());
        let changed = latest != d.notif_seen_at;
        d.notif_seen_at = latest;
        changed
    })?;
    if changed {
        persist_vault(&state)?;
    }
    Ok(())
}

#[derive(Serialize)]
pub struct Badges {
    pub notifications: usize,
}

#[tauri::command]
pub fn get_badges(state: tauri::State<AppState>) -> Badges {
    let n = state
        .app_data
        .lock()
        .map(|d| {
            d.notifications
                .iter()
                .filter(|n| n.at > d.notif_seen_at && !d.blocked.contains(&n.actor_hex))
                .count()
        })
        .unwrap_or(0);
    Badges { notifications: n }
}

// ---------------------------------------------------------------------------
// 自分のプロフィール
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct MyProfile {
    pub account: String,
    pub name: String,
    pub bio: String,
    pub avatar: String,
    pub following: usize,
    pub published: bool,
    pub device_revoked: bool,
}

#[tauri::command]
pub fn get_my_profile(state: tauri::State<AppState>) -> Result<MyProfile, String> {
    let account = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(MyProfile {
        account,
        name: d.profile_name.clone(),
        bio: d.profile_bio.clone(),
        avatar: d.profile_avatar.clone(),
        following: d
            .contacts
            .iter()
            .filter(|c| c.follow && !d.blocked.contains(&c.account_hex))
            .count(),
        published: d.last_identity_publish > 0,
        device_revoked: d.device_revoked,
    })
}

/// プロフィールの編集(表示名・自己紹介・アバター)。`avatar` は添付参照、空文字で削除。
#[tauri::command(async)]
pub fn update_profile(
    display_name: String,
    bio: String,
    avatar: Option<String>,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let avatar = match avatar.map(|a| a.trim().to_string()) {
        None => None,
        Some(a) if a.is_empty() => Some(String::new()),
        Some(a) => {
            media::parse_ref(&a).ok_or("bad attachment")?;
            Some(a)
        }
    };
    publish_identity_core(
        &state,
        Some(ProfileInput {
            name: display_name,
            bio,
            avatar,
        }),
    )
}

// ---------------------------------------------------------------------------
// 検索(手元のデータ。中央の検索サーバーは無い)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct UserHit {
    pub account: String,
    pub name: String,
    pub avatar: String,
    pub following: bool,
}

#[derive(Serialize)]
pub struct SearchResult {
    pub users: Vec<UserHit>,
    pub posts: Vec<PostInfo>,
    /// 入力がアカウント ID・招待リンクなら、その ID(ユーザーページへ案内する)。
    pub account: Option<String>,
}

#[tauri::command(async)]
pub fn search(query: String, state: tauri::State<AppState>) -> Result<SearchResult, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let q = query.trim().to_lowercase();
    let account = parse_invite(query.trim()).map(|(h, _)| h);
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    if q.is_empty() {
        return Ok(SearchResult {
            users: Vec::new(),
            posts: Vec::new(),
            account,
        });
    }
    let id_q = q.trim_start_matches('@');
    let (head, tail) = id_q.split_once('…').unwrap_or((id_q, ""));
    let id_match =
        |h: &str| !head.is_empty() && h.starts_with(head) && (tail.is_empty() || h.ends_with(tail));
    let users: Vec<UserHit> = d
        .contacts
        .iter()
        .filter(|c| !d.blocked.contains(&c.account_hex))
        .filter(|c| c.display_name.to_lowercase().contains(&q) || id_match(&c.account_hex))
        .take(20)
        .map(|c| UserHit {
            account: c.account_hex.clone(),
            name: c.display_name.clone(),
            avatar: c.avatar.clone(),
            following: c.follow,
        })
        .collect();
    let mut posts: Vec<PostInfo> = d
        .timeline
        .iter()
        .filter(|p| !d.blocked.contains(&p.author_hex))
        .filter(|p| displayable(p, &agg))
        .filter(|p| {
            p.body.to_lowercase().contains(&q)
                || id_match(&p.author_hex)
                || identity_of(&d, &p.author_hex, &self_hex)
                    .0
                    .to_lowercase()
                    .contains(&q)
        })
        .map(|p| post_info(&d, p, &self_hex, &agg))
        .collect();
    posts.sort_by_key(|p| std::cmp::Reverse(p.at));
    posts.truncate(100);
    Ok(SearchResult {
        users,
        posts,
        account,
    })
}

// ---------------------------------------------------------------------------
// みんなの投稿(ノードの「最近の掲載投稿」の一覧)
// ---------------------------------------------------------------------------

/// 「みんなの投稿」の 1 ページ。
#[derive(Serialize)]
pub struct PublicPage {
    pub posts: Vec<PostInfo>,
    /// 続きを取るときに `before` に渡す値(無ければ終わり)。
    pub next: Option<String>,
    /// つながっているノードが「みんなの投稿」に対応しているか。
    pub supported: bool,
}

/// 投稿を「みんなの投稿」に載せるか(いいね・リポストとその取り消しは載せない)。
pub(crate) fn listed_visibility(d: &AppData, refs: &[String]) -> &'static str {
    let reaction = refs.iter().any(|r| {
        [REF_LIKE, REF_UNLIKE, REF_REPOST, REF_UNREPOST]
            .iter()
            .any(|p| r.starts_with(p))
    });
    if d.list_publicly && !reaction {
        kamelio_delivery::recent::LISTED_VISIBILITY
    } else {
        "public"
    }
}

/// 続きの位置 `<投稿時刻>.<キー>@<ノード>`。一覧はノードごとに別物なので、続きは
/// 同じノードから取る。
fn parse_recent_cursor(s: &str) -> Option<((u64, Vec<u8>), String)> {
    let (pos, node) = s.split_once('@')?;
    let (t, k) = pos.split_once('.')?;
    let key = hex_decode(k)?;
    (key.len() == 56).then_some(())?;
    Some(((t.parse().ok()?, key), node.to_string()))
}

#[tauri::command(async)]
pub fn fetch_public_timeline(
    before: Option<String>,
    state: tauri::State<AppState>,
) -> Result<PublicPage, String> {
    public_timeline_core(&state, before)
}

pub(crate) fn public_timeline_core(state: &AppState, before: Option<String>) -> Result<PublicPage, String> {
    let before = match before.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => Some(parse_recent_cursor(b).ok_or("bad cursor")?),
        None => None,
    };
    let self_hex = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let own = own_node_addrs(state);
    let (mut nodes, blocked) = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        (effective_nodes(&d, &own), d.blocked.clone())
    };
    // 続きは、最初のページを返したノードからだけ取る(実効ノードに無いものは使わない)。
    let before = match before {
        Some((pos, node)) => {
            if !nodes.contains(&node) {
                return Err("bad cursor".into());
            }
            nodes.retain(|n| *n == node);
            Some(pos)
        }
        None => None,
    };
    let mut conns = NodeConns::new(state, &nodes);
    // 一覧はノードごとに別物なので、最初に答えたノードのものを使う。答えはしたが要求を
    // 知らない(古い版の)ノードと、つながらなかったノードは区別する。
    let mut keys = None;
    let mut unsupported = false;
    for i in 0..nodes.len() {
        let Some(c) = conns.get(i) else { continue };
        match c.list_recent(before.clone()) {
            Ok(k) => {
                keys = Some((k, i));
                break;
            }
            Err(kamelio_net::client::NetError::NodeError(_)) => unsupported = true,
            Err(_) => conns.mark_failed(i),
        }
    }
    let Some((mut keys, src)) = keys else {
        if unsupported {
            return Ok(PublicPage {
                posts: Vec::new(),
                next: None,
                supported: false,
            });
        }
        return Err("ノードに接続できませんでした".into());
    };
    let src_addr = nodes[src].clone();
    // ノードの応答は信用しない(件数を有界にし、形の合わないキーは捨てる)。
    keys.truncate(kamelio_delivery::recent::RECENT_PAGE);
    let next = (keys.len() >= kamelio_delivery::recent::RECENT_PAGE)
        .then(|| keys.last().map(|(k, t)| format!("{t}.{}@{src_addr}", hex_encode(k))))
        .flatten();
    let mut lists: HashMap<[u8; 32], Option<kamelio_core::objects::DeviceList>> = HashMap::new();
    let mut posts: Vec<CachedPost> = Vec::new();
    let t_now = now();
    for (key, _) in &keys {
        if key.len() != 56 {
            continue;
        }
        let mut author = [0u8; 32];
        author.copy_from_slice(&key[..32]);
        let mut device = [0u8; 16];
        device.copy_from_slice(&key[32..48]);
        let mut seq = [0u8; 8];
        seq.copy_from_slice(&key[48..]);
        let seq = u64::from_be_bytes(seq);
        if blocked.contains(&hex_encode(&author)) {
            continue;
        }
        let list = lists
            .entry(author)
            .or_insert_with(|| device_vk(state, &mut conns, &author));
        let Some(list) = list.as_ref().filter(|l| t_now < l.expires_at) else {
            continue;
        };
        let Some(entry) = list.devices.iter().find(|d| d.device_id == device) else {
            continue;
        };
        let Ok(vk) = HybridVerifyingKey::from_bytes(&entry.verify_key) else {
            continue;
        };
        // 投稿者自身が掲載を選んだものだけを表示する(ノードが他の投稿を混ぜても出さない)。
        let check = |b: &[u8]| -> Option<SignedObject<PublicPost>> {
            let obj = SignedObject::<PublicPost>::decode_envelope(b).ok()?;
            obj.verify(&vk).ok()?;
            (obj.payload.author_id == author
                && obj.payload.device_id == device
                && obj.payload.visibility == kamelio_delivery::recent::LISTED_VISIBILITY)
                .then_some(obj)
        };
        let Some(obj) = conns.fetch_post(key, &check).ok().flatten() else {
            continue;
        };
        if !key_matches(seq, &obj.payload) {
            continue;
        }
        let p = to_cached(seq, &obj.payload);
        if !is_reaction_only(&p) && !posts.iter().any(|x| x.id == p.id && x.author_hex == p.author_hex) {
            posts.push(p);
        }
    }
    // 返信・詳細画面から参照できるよう、一時保持に入れる。
    remember_foreign(state, &posts);
    // フォローしていない相手からの、自分の投稿への返信も通知にする(署名は確かめ済み)。
    let added = with_app_data(state, |d| {
        let before = d.notifications.len();
        let last = d.notifications.last().map(|n| n.id.clone());
        notify_from_posts(d, &self_hex, &posts);
        d.notifications.len() != before || d.notifications.last().map(|n| n.id.clone()) != last
    })?;
    if added {
        let _ = persist_vault(state);
    }
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    let mut out: Vec<PostInfo> = posts.iter().map(|p| post_info(&d, p, &self_hex, &agg)).collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    Ok(PublicPage {
        posts: out,
        next,
        supported: true,
    })
}

#[tauri::command]
pub fn get_list_publicly(state: tauri::State<AppState>) -> bool {
    state.app_data.lock().map(|d| d.list_publicly).unwrap_or(true)
}

/// 「みんなの投稿」への掲載を切り替える(これからの投稿に効く。公開済みの投稿は変わらない)。
#[tauri::command(async)]
pub fn set_list_publicly(enabled: bool, state: tauri::State<AppState>) -> Result<(), String> {
    with_app_data(&state, |d| d.list_publicly = enabled)?;
    persist_vault(&state)
}

#[cfg(all(test, not(kamelio_web)))]
mod tests {
    use super::*;

    fn post(id: &str, author: &str, body: &str, at: u64, refs: Vec<String>) -> CachedPost {
        CachedPost {
            id: id.into(),
            author_hex: author.into(),
            device_hex: "d".repeat(32),
            body: body.into(),
            at,
            key_seq: at,
            refs,
        }
    }

    #[test]
    fn post_keys_roundtrip_and_reject_junk() {
        let k = post_key_str(&"ab".repeat(32), &"cd".repeat(16), 42, &"ef".repeat(32));
        let p = parse_post_key(&k).unwrap();
        assert_eq!(p.key_seq, 42);
        assert!(parse_post_key(&format!("{k}.x")).is_none());
        assert!(parse_post_key(&k.replace(".42.", ".-1.")).is_none());
        assert!(parse_post_key("zz.cd.1.ef").is_none());
        let refs = vec![
            format!("lk:{k}"),
            "lk:nonsense".into(),
            "xx:whatever".into(),
            format!(
                "att:km1|image/png|10|1|{}|{}|{}",
                "aa".repeat(32),
                "bb".repeat(32),
                "cc".repeat(32)
            ),
        ];
        assert_eq!(sanitize_refs(&refs).len(), 2);
    }

    #[test]
    fn likes_count_latest_action_per_account() {
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let b = "33".repeat(32);
        let target = post_key_str(&me, &"dd".repeat(16), 1, &"ee".repeat(32));
        let mut d = AppData::new();
        d.timeline = vec![
            post("p1", &a, "", 10, vec![format!("lk:{target}")]),
            post("p2", &a, "", 20, vec![format!("ul:{target}")]),
            post("p3", &b, "", 15, vec![format!("lk:{target}")]),
            post("p4", &b, "いいね", 16, vec![format!("re:{target}")]),
            post("p5", &a, "", 30, vec![format!("rp:{target}")]),
        ];
        let agg = aggregate(&d, &me);
        assert_eq!(agg.likes.get(&target), Some(&1)); // a は取り消し済み、b だけ
        assert_eq!(agg.replies.get(&target), Some(&1));
        assert_eq!(agg.reposts.get(&target), Some(&1));
        assert!(agg.shown_reposts.contains("p5"));
        // いいねだけの投稿は一覧に出さない。返信・リポストは出す。
        assert!(!displayable(&d.timeline[0], &agg));
        assert!(displayable(&d.timeline[3], &agg));
        assert!(displayable(&d.timeline[4], &agg));
        // 自分の投稿への反応を通知にする(二重には足さない)。
        let new_posts = d.timeline.clone();
        notify_from_posts(&mut d, &me, &new_posts);
        notify_from_posts(&mut d, &me, &new_posts);
        let kinds: Vec<&str> = d.notifications.iter().map(|n| n.kind.as_str()).collect();
        assert_eq!(kinds.iter().filter(|k| **k == "like").count(), 2);
        assert_eq!(kinds.iter().filter(|k| **k == "reply").count(), 1);
        assert_eq!(kinds.iter().filter(|k| **k == "repost").count(), 1);
    }

    #[test]
    fn app_meta_roundtrip_and_sanitizes() {
        let m = AppMeta {
            atts: vec![format!(
                "km1|image/png|10|1|{}|{}|{}",
                "aa".repeat(32),
                "bb".repeat(32),
                "cc".repeat(32)
            )],
            sync_peer: Some("ab".repeat(32)),
            group_leave: None,
            follow: Some("cd".repeat(32)),
        };
        let back = AppMeta::decode(&m.encode().unwrap());
        assert_eq!(back.atts, m.atts);
        assert_eq!(back.sync_peer, m.sync_peer);
        assert_eq!(back.follow, m.follow);
        assert!(AppMeta::default().encode().is_none());
        // 形式違いの欄は捨てる。
        use kamelio_cbor::Value;
        let junk = kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("att", Value::Array(vec![Value::text("km1|image/svg+xml")])),
            ("sync", Value::text("not hex")),
        ]))
        .unwrap();
        let j = AppMeta::decode(&junk);
        assert!(j.atts.is_empty() && j.sync_peer.is_none());
    }
}
