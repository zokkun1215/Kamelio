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
//   mn:<アカウント> メンション         dl:<投稿キー>   自分の投稿の削除
//   vt:<投稿キー>:<選択> 投票(本文は空)
// 本文つきの rp: は引用リポスト。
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
pub(crate) const REF_ALT: &str = "alt:";
pub(crate) const MAX_ALT_CHARS: usize = 200;
pub(crate) const REF_MENTION: &str = "mn:";
pub(crate) const REF_DELETE: &str = "dl:";
pub(crate) const REF_VOTE: &str = "vt:";
/// 投票の選択部分の長さ上限(形式検査用。実際の選択肢数は最大 4)。
const MAX_VOTE_SELECTION_LEN: usize = 32;
/// 1 件の対象について残す自分の投票操作の数(削除で 1 つ前に戻れるようにする)。
pub(crate) const MAX_VOTE_OPS_PER_TARGET: usize = 4;
/// 1 件の投稿から読む参照の数の上限(相手由来なので有界にする)。
/// 古いアプリは知らない参照(mn: など)を捨てるので、増やしても互換。
const MAX_REFS: usize = 16;
/// 1 件の投稿でメンションできる相手の数。
pub(crate) const MAX_MENTIONS: usize = 5;
pub(crate) const MAX_REF_LEN: usize = 600;
/// 投稿本文の上限(バイト)。
const MAX_POST_BYTES: usize = 4096;
/// 手元に一時保持する、ネットワークから直接取った投稿(ユーザーページ・返信先など)。
const MAX_FOREIGN_POSTS: usize = 500;
/// ユーザーページで 1 端末から取る投稿の数。
const USER_PAGE_POSTS: usize = 20;
/// ユーザーページで 1 端末について確認する最新キーの数(反応だけの投稿が続いても
/// 投稿を見つけられるよう、投稿数の何倍かをまとめて取る)。
const USER_PAGE_FETCH_KEYS: usize = 256;
/// ユーザーページの投稿取得 1 回あたりのキー数(バッチ非対応の古いノードでは
/// 1 件ずつの取得になるため、小さめに区切って増幅を抑える)。
const USER_PAGE_FETCH_CHUNK: usize = 64;
/// 自分のプロフィール用にノードから取得する過去投稿のキャッシュ(取得時刻からこの秒数)。
const OWN_PROFILE_CACHE_SECS: u64 = 300;
/// 自分のプロフィール用に取得する 1 端末あたりの最新キー数(反応投稿を含む)。
const OWN_PROFILE_SEQS_PER_DEVICE: usize = 512;
/// 自分のプロフィール用に取得するキー総数の上限(端末数で分配する)。
const OWN_PROFILE_MAX_KEYS: usize = 4096;
/// 「みんなの投稿」の 1 ページで表示名・アイコンを調べる投稿者の数(バッチ RPC 2 往復でまとめて取得)。
const MAX_NAME_LOOKUPS: usize = 64;

/// 自分のプロフィール用の過去投稿キャッシュ(セッション内に 1 件)。
pub(crate) struct OwnProfileCacheEntry {
    gen: u64,
    at: u64,
    posts: Vec<CachedPost>,
    /// 取得時に手元にあった自分の投稿キー位置(キャッシュに入れた投稿の位置を除く)。
    /// これらが手元から消えたら、キャッシュを使わず取り直す。
    local_keys: Vec<(String, u64)>,
}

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
    if seq_text.is_empty()
        || seq_text.len() > 20
        || !seq_text.bytes().all(|c| c.is_ascii_digit())
        || (seq_text.len() > 1 && seq_text.starts_with('0'))
    {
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

/// 投稿の同一性は (著者, 端末, post_id) で決まる。キー連番は配置の詳細で、
/// アプリ(device_sequence + 1)と CLI(device_sequence)で 1 ずれるため同一性の
/// 比較・集計には使わない。第三者が署名済みの投稿をもう一方の位置にミラーしても、
/// 同一性ベースの照合では 1 つの投稿に収束する(ミラーで投票・削除がすれ違わない)。
/// 返す形は "<author>.<device>.<post_id>"(連番を落としたキー)。
pub(crate) fn identity_of_post_key(key: &str) -> String {
    match parse_post_key(key) {
        Some(k) => format!(
            "{}.{}.{}",
            hex_encode(&k.author),
            hex_encode(&k.device),
            hex_encode(&k.post_id)
        ),
        None => key.to_string(),
    }
}

/// キャッシュした投稿の同一性キー(`identity_of_post_key` と同じ形)。
pub(crate) fn cached_identity(p: &CachedPost) -> String {
    format!("{}.{}.{}", p.author_hex, p.device_hex, p.id)
}

/// 添付の Alt テキスト参照(`alt:<idx>:<説明文>`)として正しいか。
/// 添付は 1 投稿 4 件までなので idx もその範囲。説明文は文字数と参照長の両方で抑える。
fn valid_alt_ref(rest: &str) -> bool {
    let Some((idx_s, text)) = rest.split_once(':') else {
        return false;
    };
    if idx_s.is_empty()
        || idx_s.len() > 4
        || !idx_s.bytes().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    let Ok(idx) = idx_s.parse::<usize>() else {
        return false;
    };
    idx < MAX_ATTS_PER_ITEM
        && !text.trim().is_empty()
        && text.chars().count() <= MAX_ALT_CHARS
}

/// Alt テキスト参照を作る。文字数だけでなく参照全体のバイト長も MAX_REF_LEN に収める
/// (絵文字など多バイト文字だけで 200 文字入れると他のクライアントで参照ごと捨てられる)。
fn build_alt_ref(index: usize, text: &str) -> Option<String> {
    let prefix = format!("{REF_ALT}{index}:");
    let max_bytes = MAX_REF_LEN.saturating_sub(prefix.len());
    let mut clean = String::new();
    for ch in text.trim().chars().take(MAX_ALT_CHARS) {
        if clean.len() + ch.len_utf8() > max_bytes {
            break;
        }
        clean.push(ch);
    }
    if clean.is_empty() {
        None
    } else {
        Some(format!("{prefix}{clean}"))
    }
}

fn valid_ref(r: &str) -> bool {
    if r.len() > MAX_REF_LEN {
        return false;
    }
    if let Some(rest) = r.strip_prefix(REF_ATT) {
        return media::parse_ref(rest).is_some();
    }
    if let Some(rest) = r.strip_prefix(REF_ALT) {
        return valid_alt_ref(rest);
    }
    if let Some(rest) = r.strip_prefix(REF_MENTION) {
        return hex_to_account(rest).is_some();
    }
    if let Some(rest) = r.strip_prefix(REF_VOTE) {
        return split_vote_ref(rest).is_some();
    }
    [
        REF_REPLY,
        REF_REPOST,
        REF_UNREPOST,
        REF_LIKE,
        REF_UNLIKE,
        REF_DELETE,
    ]
    .iter()
    .any(|p| {
        r.strip_prefix(p)
            .is_some_and(|rest| parse_post_key(rest).is_some())
    })
}

/// 相手由来の参照を検査して残す(形式違い・過大なもの・重複は捨てる。16 進は小文字に揃える)。
/// Alt テキストは表示文なので大文字小文字を変えない。
pub(crate) fn sanitize_refs(refs: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in refs.iter().take(MAX_REFS * 2) {
        if !valid_ref(r) {
            continue;
        }
        // 添付参照(MIME を含む)と Alt テキスト以外は 16 進の大文字小文字を揃える。
        let normalized = if r.starts_with(REF_ATT) || r.starts_with(REF_ALT) {
            r.clone()
        } else {
            r.to_ascii_lowercase()
        };
        if out.iter().any(|x| x == &normalized) {
            continue;
        }
        out.push(normalized);
        if out.len() >= MAX_REFS {
            break;
        }
    }
    out
}

/// 相手由来の CW を表示用の長さに収める(空・空白だけなら無し)。
pub(crate) fn sanitize_cw(cw: Option<&str>) -> Option<String> {
    cw.map(|x| {
        x.trim()
            .chars()
            .take(crate::engine::MAX_MOD_CW_CHARS)
            .collect::<String>()
    })
    .filter(|x| !x.is_empty())
}

/// vt: 参照の残り(`<投稿キー>:<選択>`)を形式だけで分ける。
/// 選択は数字とカンマだけ・上限以内。昇順・重複なしの検査は集計側で行う。
fn split_vote_ref(rest: &str) -> Option<(&str, &str)> {
    let (key, choices) = rest.split_once(':')?;
    if parse_post_key(key).is_none()
        || choices.is_empty()
        || choices.len() > MAX_VOTE_SELECTION_LEN
        || !choices.bytes().all(|c| c.is_ascii_digit() || c == b',')
    {
        return None;
    }
    Some((key, choices))
}

/// 選択部分を厳格な形式(昇順・重複なし・空要素なし)で読む。
fn parse_vote_choices(text: &str) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        if part.is_empty() || part.len() > 2 || !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let n: u32 = part.parse().ok()?;
        if out.last().is_some_and(|last| *last >= n) {
            return None;
        }
        out.push(n);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[allow(dead_code)]
fn vote_choices_text(choices: &[u32]) -> String {
    choices
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn vote_choices_valid(poll: &kamelio_core::objects::Poll, choices: &[u32]) -> bool {
    !choices.is_empty()
        && choices.windows(2).all(|w| w[0] < w[1])
        && choices.iter().all(|c| (*c as usize) < poll.options.len())
        && (poll.multi || choices.len() == 1)
}

pub(crate) fn ref_target<'a>(refs: &'a [String], prefix: &str) -> Option<&'a str> {
    refs.iter().find_map(|r| r.strip_prefix(prefix))
}

pub(crate) fn atts_of(refs: &[String]) -> Vec<String> {
    refs.iter()
        .filter_map(|r| r.strip_prefix(REF_ATT))
        .map(str::to_string)
        .collect()
}

/// 添付ごとの Alt テキスト(`alt:<idx>:<説明文>`)を添付順に並べて返す。1 件も無ければ空。
pub(crate) fn alts_of(refs: &[String], att_count: usize) -> Vec<String> {
    if att_count == 0 {
        return Vec::new();
    }
    let mut out = vec![String::new(); att_count];
    let mut any = false;
    for r in refs {
        let Some(rest) = r.strip_prefix(REF_ALT) else { continue };
        let Some((idx_s, text)) = rest.split_once(':') else { continue };
        let Ok(idx) = idx_s.parse::<usize>() else { continue };
        if idx < att_count && out[idx].is_empty() {
            let clean: String = text.trim().chars().take(MAX_ALT_CHARS).collect();
            if !clean.is_empty() {
                out[idx] = clean;
                any = true;
            }
        }
    }
    if any { out } else { Vec::new() }
}

/// メンションした相手(16 進)。
pub(crate) fn mentions_of(refs: &[String]) -> Vec<String> {
    refs.iter()
        .filter_map(|r| r.strip_prefix(REF_MENTION))
        .map(str::to_string)
        .collect()
}

/// 画面に出さない投稿(いいね・取り消し・削除だけの投稿)。
pub(crate) fn is_reaction_only(p: &CachedPost) -> bool {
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
    /// フォロー解除の通知(解除した側のアカウント、16 進)。
    pub unfollow: Option<String>,
    /// 反応の通知: 相手の投稿に触れた自分の投稿のキー(返信・引用・いいね・リポスト・
    /// メンションとその取り消し)。受信側はノードから投稿を取って署名を確かめる。
    pub notice: Option<String>,
    /// 送信者のアカウント(16 進)。DM を受けた側が連絡先でない相手を特定できるように
    /// 送る側が添える。名乗りは信用せず、端末リストで送信端末の鍵を確かめてから使う。
    pub sacct: Option<String>,
    /// DM の既読水位(見た相手のメッセージの最大 at)。
    pub wm: Option<u64>,
    /// 消えるメッセージのタイマー(秒)の同期ヒント。送り手のこの会話での現在の設定。
    /// 0 は「オフ」の明示(受け手はヒントが無い旧クライアントと区別する)。
    pub disappear_ttl: Option<u64>,
    /// タイマーを設定した時刻(unix 秒)。同期の競合は新しい方が勝つ。
    pub disappear_set_at: Option<u64>,
}

impl AppMeta {
    pub fn is_empty(&self) -> bool {
        self.atts.is_empty()
            && self.sync_peer.is_none()
            && self.group_leave.is_none()
            && self.follow.is_none()
            && self.unfollow.is_none()
            && self.notice.is_none()
            && self.sacct.is_none()
            && self.wm.is_none()
            && self.disappear_ttl.is_none()
            && self.disappear_set_at.is_none()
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
        if let Some(f) = &self.unfollow {
            fields.push(("uf", Value::text(f.clone())));
        }
        if let Some(k) = &self.notice {
            fields.push(("nt", Value::text(k.clone())));
        }
        if let Some(a) = &self.sacct {
            fields.push(("sa", Value::text(a.clone())));
        }
        if let Some(wm) = self.wm {
            fields.push(("wm", Value::Uint(wm)));
        }
        if let (Some(ttl), Some(set_at)) = (self.disappear_ttl, self.disappear_set_at) {
            fields.push(("dt", Value::Uint(ttl)));
            fields.push(("ds", Value::Uint(set_at)));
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
            unfollow: v
                .get_text("uf")
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| hex_to_account(s).is_some()),
            notice: v
                .get_text("nt")
                .filter(|s| s.len() <= MAX_REF_LEN)
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| parse_post_key(s).is_some()),
            sacct: v
                .get_text("sa")
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| hex_to_account(s).is_some()),
            wm: v.get_uint("wm"),
            disappear_ttl: v.get_uint("dt"),
            disappear_set_at: v.get_uint("ds"),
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
    /// 添付画像ごとの代替テキスト(1 件も設定されていなければ空)。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alt_texts: Vec<String>,
    pub reply_to: Option<String>,
    pub repost_of: Option<String>,
    pub like_count: usize,
    pub reply_count: usize,
    pub repost_count: usize,
    pub liked: bool,
    pub reposted: bool,
    pub bookmarked: bool,
    pub verified: bool,
    /// メンションした相手。
    pub mentions: Vec<MentionInfo>,
    /// 投稿の直後だけ: 確定(保存)したが、どのノードにもまだ置けていない
    /// (自分の投稿の定期的な置き直しで後から届く)。
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub undelivered: bool,
    /// 有効な投票と、同期済みの範囲での集計。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poll: Option<PollInfo>,
    /// モデレーションによる折りたたみ判定(なければ None)。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moderation: Option<crate::engine::moderation::ModerationInfo>,
}

#[derive(Serialize, Clone)]
pub struct PollInfo {
    pub options: Vec<String>,
    pub end: u64,
    pub multi: bool,
    /// 選択肢ごとの投票者数。
    pub counts: Vec<usize>,
    /// 有効な最終投票をしたアカウント数。
    pub total: usize,
    /// 自分の現在の選択(未投票なら空)。
    pub my_votes: Vec<u32>,
}

#[derive(Serialize, Clone)]
pub struct MentionInfo {
    pub account: String,
    pub name: String,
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
        None => match extras::cached_identity(self_hex, hex) {
            Some((name, avatar)) if !name.is_empty() => (name, avatar, false),
            _ => match extras::account_known_name(d, hex) {
                Some(name) => (name, String::new(), false),
                None => (
                    format!("{}…", &hex[..8.min(hex.len())]),
                    String::new(),
                    false,
                ),
            },
        },
    }
}

/// フォロー中のアカウントの反応の集計(自分の反応は my_likes / my_reposts が正本)。
#[derive(Clone)]
pub(crate) struct VoteCast {
    actor: String,
    choices: Vec<u32>,
    at: u64,
    seq: u64,
    dev: String,
}

pub(crate) struct Agg {
    likes: HashMap<String, usize>,
    replies: HashMap<String, usize>,
    reposts: HashMap<String, usize>,
    /// 対象ごとの投票操作(選択の最終決定は対象の poll を見て行う)。
    votes: HashMap<String, Vec<VoteCast>>,
    /// 表示するリポスト投稿(各リポスト者・対象ごとに、最後の操作がリポストのもの)。
    shown_reposts: HashSet<String>,
    /// 集計の対象にリポスト・取り消しがあった (著者, 対象) の組。
    /// 手元に連鎖がある相手だけが入る — ここに無い組は「取り消されたか不明」で、
    /// 「取り消された」とは言えない(フォロー外のリポストを隠す根拠にはならない)。
    known_repost_pairs: HashSet<(String, String)>,
    /// 著者自身が削除した投稿のキー。
    pub deleted: HashSet<String>,
    /// 自分のいいね操作の現状態(最新の操作が on の対象の同一性キー)。
    /// 描画のたびに投稿数 × 操作数の走査をしないよう、集計のとき 1 度だけ作る。
    my_like_on: HashSet<String>,
    /// 自分のリポスト操作の現状態(同上)。
    my_repost_on: HashSet<String>,
    /// 対象の同一性キーごとの自分の投票操作(my_vote_ops の index、スタンプの新しい順)。
    my_votes: HashMap<String, Vec<usize>>,
}

pub(crate) fn aggregate(d: &AppData, self_hex: &str) -> Agg {
    // リアクションの新旧は (作成時刻, 端末連番, 端末 ID) で比べる。同値のタイを
    // キャッシュの並び順に依存させると端末間で集計が食い違う。
    type Ord3 = (u64, u64, String);
    let mut like: HashMap<(String, String), (Ord3, bool)> = HashMap::new();
    let mut rep: HashMap<(String, String), (Ord3, bool, String)> = HashMap::new();
    let mut replies: HashMap<String, usize> = HashMap::new();
    let mut votes: HashMap<String, Vec<VoteCast>> = HashMap::new();
    // 削除・反応の対象はすべて同一性キー(キー連番を落としたもの)で持つ。
    // アプリと CLI で連番の取り決めが 1 ずれ、第三者が署名済み投稿をもう一方の
    // 位置にミラーできてしまうため、連番つきのまま比較すると照合がすれ違う。
    let mut deleted: HashSet<String> = d
        .deleted_posts
        .iter()
        .map(|k| identity_of_post_key(k))
        .collect();
    // 通知で確かめた削除(投稿が押し出されても残る記録)も常に効かせる。
    deleted.extend(d.inbound_deleted.iter().cloned());
    deleted.extend(d.inbound_deleted_speculative.iter().cloned());
    // 自分の操作の重ね合わせを 1 度だけ作る。操作は新しい順に並んでいるので、
    // 対象ごとに最初に現れたものが最新の状態。これを毎回の描画で投稿ごとに
    // なめ直すと、操作の育ったアカウントでは確保だけで描画が数秒止まる。
    let mut my_like_on: HashSet<String> = HashSet::new();
    let mut my_repost_on: HashSet<String> = HashSet::new();
    for (ops, out) in [
        (&d.my_like_ops, &mut my_like_on),
        (&d.my_repost_ops, &mut my_repost_on),
    ] {
        let mut seen = HashSet::new();
        for o in ops.iter() {
            let id = identity_of_post_key(&o.target);
            if seen.insert(id.clone()) && o.on {
                out.insert(id);
            }
        }
    }
    let mut my_votes: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, o) in d.my_vote_ops.iter().enumerate() {
        my_votes
            .entry(identity_of_post_key(&o.target))
            .or_default()
            .push(i);
    }
    // 先に削除を集める(削除の投稿が対象より前に並んでいても効くように)。削除は著者自身の
    // ものだけ有効(他人の投稿は消せない)。
    for p in d.timeline.iter().chain(d.inbound.iter()) {
        if d.blocked.contains(&p.author_hex) {
            continue;
        }
        for t in p.refs.iter().filter_map(|r| r.strip_prefix(REF_DELETE)) {
            if t.split('.').next() == Some(p.author_hex.as_str()) {
                deleted.insert(identity_of_post_key(t));
            }
        }
    }
    // 同期した投稿と、相手からの通知で確かめた投稿(同じものは 1 度だけ数える)。削除された
    // 投稿の反応(いいね・リポスト・引用・返信)は数えない。
    let mut seen_ids: HashSet<(&str, &str, &str)> = HashSet::new();
    for p in d.timeline.iter().chain(d.inbound.iter()) {
        if d.blocked.contains(&p.author_hex)
            || !seen_ids.insert((p.author_hex.as_str(), p.device_hex.as_str(), p.id.as_str()))
        {
            continue;
        }
        if deleted.contains(&cached_identity(p)) {
            continue;
        }
        let ord: Ord3 = (p.created_at, p.device_sequence, p.device_hex.clone());
        let mut reply_targets: HashSet<String> = HashSet::new();
        for r in &p.refs {
            if let Some(t) = r.strip_prefix(REF_LIKE).map(identity_of_post_key) {
                let e = like
                    .entry((p.author_hex.clone(), t))
                    .or_insert((ord.clone(), true));
                if ord >= e.0 {
                    *e = (ord.clone(), true);
                }
            } else if let Some(t) = r.strip_prefix(REF_UNLIKE).map(identity_of_post_key) {
                let e = like
                    .entry((p.author_hex.clone(), t))
                    .or_insert((ord.clone(), false));
                if ord >= e.0 {
                    *e = (ord.clone(), false);
                }
            } else if let Some(t) = r.strip_prefix(REF_REPOST).map(identity_of_post_key) {
                // 本文・添付のある rp: は引用リポスト — 元の投稿のリポスト数には入れない。
                // 引用は独立した投稿で、書いた側の意図は素のリポスト(推薦としての拡散)とは
                // 限らない(批判の引用で元の投稿のリポスト数が増えるのは誤り)。通知の
                // 区別(notify_from_posts)と同じ判定。
                if p.body.trim().is_empty() && atts_of(&p.refs).is_empty() {
                    let e = rep
                        .entry((p.author_hex.clone(), t))
                        .or_insert_with(|| (ord.clone(), true, cached_identity(p)));
                    if ord >= e.0 {
                        *e = (ord.clone(), true, cached_identity(p));
                    }
                }
            } else if let Some(t) = r.strip_prefix(REF_UNREPOST).map(identity_of_post_key) {
                if p.body.trim().is_empty() && atts_of(&p.refs).is_empty() {
                    let e = rep
                        .entry((p.author_hex.clone(), t))
                        .or_insert((ord.clone(), false, String::new()));
                    if ord >= e.0 {
                        *e = (ord.clone(), false, String::new());
                    }
                }
            } else if let Some(t) = r.strip_prefix(REF_REPLY).map(identity_of_post_key) {
                // 同じ投稿に同じ相手への re: が複数あっても 1 件として数える
                // (ノードの反応索引も投稿キーごとに 1 件。重複参照で数を水増しさせない)。
                if reply_targets.insert(t.clone()) {
                    *replies.entry(t).or_default() += 1;
                }
            } else if let Some(rest) = r.strip_prefix(REF_VOTE) {
                // vt: 単体の投稿だけを数える(vote_target_of と同じ規則。
                // 数える側と検証する側がずれると対象ごとの枠を迂回できる)。
                let single = p.refs.len() == 1;
                if p.body.is_empty() && single {
                    if let Some((target, text)) = split_vote_ref(rest) {
                        if let Some(choices) = parse_vote_choices(text) {
                            votes
                                .entry(identity_of_post_key(target))
                                .or_default()
                                .push(VoteCast {
                                    actor: p.author_hex.clone(),
                                    choices,
                                    at: p.created_at,
                                    seq: p.device_sequence,
                                    dev: p.device_hex.clone(),
                                });
                        }
                    }
                }
            }
        }
    }
    let mut likes: HashMap<String, usize> = HashMap::new();
    for ((actor, t), (_, on)) in &like {
        if *on && actor != self_hex {
            *likes.entry(t.clone()).or_default() += 1;
        }
    }
    let mut reposts: HashMap<String, usize> = HashMap::new();
    let mut shown_reposts = HashSet::new();
    let mut known_repost_pairs = HashSet::new();
    for ((actor, t), (_, on, pid)) in &rep {
        known_repost_pairs.insert((actor.clone(), t.clone()));
        let active = if actor == self_hex {
            my_repost_on.contains(t)
        } else {
            *on
        };
        if !active {
            continue;
        }
        if actor != self_hex {
            *reposts.entry(t.clone()).or_default() += 1;
        }
        if !pid.is_empty() {
            shown_reposts.insert(pid.clone());
        }
    }
    Agg {
        likes,
        replies,
        reposts,
        votes,
        shown_reposts,
        known_repost_pairs,
        deleted,
        my_like_on,
        my_repost_on,
        my_votes,
    }
}

/// アカウントごとの投票の現状態: スタンプ(投稿時刻, 端末の連番, 端末)とその選択。
type VoteBest = HashMap<String, ((u64, u64, String), Vec<u32>)>;

/// 対象の poll で投票を数える。終了を超える操作と不正な選択を除き、
/// アカウントごとにスタンプの最後の 1 件だけを数える。
fn poll_info_for(
    d: &AppData,
    poll: &kamelio_core::objects::Poll,
    key: &str,
    agg: &Agg,
    self_hex: &str,
) -> PollInfo {
    let mut best: VoteBest = HashMap::new();
    let mut offer = |actor: &str, at: u64, seq: u64, dev: &str, choices: &[u32]| {
        if at > poll.end || !vote_choices_valid(poll, choices) {
            return;
        }
        let stamp = (at, seq, dev.to_string());
        if best.get(actor).is_none_or(|(cur, _)| stamp >= *cur) {
            best.insert(actor.to_string(), (stamp, choices.to_vec()));
        }
    };
    if let Some(casts) = agg.votes.get(&identity_of_post_key(key)) {
        for v in casts {
            offer(&v.actor, v.at, v.seq, &v.dev, &v.choices);
        }
    }
    // 自分の投票は永続化した操作を正本として重ねる(キャッシュが間引かれても残る)。
    // 削除済み・期限外・選択が不正なものは飛ばし、最初の有効な操作を採用する
    // (削除は取消しで、1 つ前の投票に戻る)。
    if let Some(op) = effective_vote_op(d, agg, key, poll) {
        offer(self_hex, op.at, op.seq, &op.dev, &op.choices);
    }
    let mut counts = vec![0usize; poll.options.len()];
    for (_, choices) in best.values() {
        for c in choices {
            if let Some(n) = counts.get_mut(*c as usize) {
                *n += 1;
            }
        }
    }
    PollInfo {
        options: poll.options.clone(),
        end: poll.end,
        multi: poll.multi,
        total: best.len(),
        counts,
        my_votes: best
            .get(self_hex)
            .map(|(_, c)| c.clone())
            .unwrap_or_default(),
    }
}

pub(crate) fn post_info(d: &AppData, p: &CachedPost, self_hex: &str, agg: &Agg) -> PostInfo {
    let key = cached_key(p);
    let (name, avatar, verified) = identity_of(d, &p.author_hex, self_hex);
    let liked = agg.my_like_on.contains(&cached_identity(p));
    let reposted = agg.my_repost_on.contains(&cached_identity(p));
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
        alt_texts: alts_of(&p.refs, atts_of(&p.refs).len()),
        reply_to: ref_target(&p.refs, REF_REPLY).map(str::to_string),
        repost_of: ref_target(&p.refs, REF_REPOST).map(str::to_string),
        like_count: agg.likes.get(&cached_identity(p)).copied().unwrap_or(0) + liked as usize,
        reply_count: agg.replies.get(&cached_identity(p)).copied().unwrap_or(0),
        repost_count: agg.reposts.get(&cached_identity(p)).copied().unwrap_or(0) + reposted as usize,
        liked,
        reposted,
        bookmarked: d
            .bookmarks
            .iter()
            .any(|b| identity_of_post_key(&b.key) == cached_identity(p)),
        verified,
        mentions: mentions_of(&p.refs)
            .into_iter()
            .map(|a| MentionInfo {
                name: identity_of(d, &a, self_hex).0,
                account: a,
            })
            .collect(),
        undelivered: false,
        poll: p
            .poll
            .as_ref()
            .map(|poll| poll_info_for(d, poll, &key, agg, self_hex)),
        moderation: None,
    }
}

/// 投稿を一覧に出すか(反応だけの投稿・取り消されたリポスト・削除された投稿は出さない)。
pub(crate) fn displayable(p: &CachedPost, agg: &Agg) -> bool {
    if is_reaction_only(p) || agg.deleted.contains(&cached_identity(p)) {
        return false;
    }
    // 本文の無いリポストは、まだ有効で、元の投稿が削除されていないものだけ
    // (中身は元の投稿なので、削除後も出すと消したはずの投稿が残って見える)。
    if p.body.trim().is_empty() && atts_of(&p.refs).is_empty() {
        if let Some(t) = ref_target(&p.refs, REF_REPOST) {
            // 集計に連鎖のある相手(フォロー中・自分)は、取り消されていない最新の
            // リポストだけを出す(従来どおり)。集計に無い相手 — 「みんなの投稿」や
            // ユーザーページでネットワークから直接取ったフォロー外のリポスト — は
            // 取り消されたと言える根拠がないので、有効だったものとして出す。
            let known = agg
                .known_repost_pairs
                .contains(&(p.author_hex.clone(), identity_of_post_key(t)));
            let active_or_unknown = !known || agg.shown_reposts.contains(&cached_identity(p));
            return active_or_unknown && !agg.deleted.contains(&identity_of_post_key(t));
        }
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
        .filter(|p| displayable(p, &agg) && !extras::is_muted(&d, p, self_hex))
        .filter_map(|p| crate::engine::moderation::visible_post_info(&d, p, self_hex, &agg))
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    out.truncate(200);
    Ok(out)
}

/// 自分の投稿だけ(プロフィール画面)。
///
/// ローカルのタイムラインキャッシュは上限で古い自分の投稿を押し出すため、
/// プロフィールではノードからも自分の過去投稿(署名検証済み)を取得して合わせる。
/// 取得結果はセッション内だけキャッシュし、古い投稿を見返せるようにする。
#[tauri::command(async)]
pub fn my_posts(state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    my_posts_core(&state)
}

pub(crate) fn my_posts_core(state: &AppState) -> Result<Vec<PostInfo>, String> {
    let scope = ViewerScope::capture(state)?;
    let self_hex = scope.viewer_hex.clone();
    let (fetched, fresh) = own_profile_history(state, &scope).unwrap_or_default();
    if !scope.is_current(state) {
        return Err(ACCOUNT_SWITCHED.into());
    }
    if fresh && !fetched.is_empty() {
        // 別端末でした削除がノードから取得できたら、手元の削除の記録にも入れる
        // (期限延長で元の投稿を置き直さない・取消し済みの投票を戻さない)。
        {
            let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
            if !scope.is_current(state) {
                return Err(ACCOUNT_SWITCHED.into());
            }
            let changed = with_app_data(state, |d| {
                extras::record_own_deletions(d, &self_hex, &fetched)
            })?;
            if changed {
                crate::persist_vault_locked(state)?;
            }
        }
        // プロフィールから開いた古い投稿を投票・ブックマーク・返信先取得でも
        // 見つけられるように、セッション内の直近キャッシュにも入れる。
        // 反応だけの投稿(いいね・削除・投票など)で枠を使わない。
        let cacheable: Vec<CachedPost> = fetched
            .iter()
            .filter(|p| !is_reaction_only(p))
            .cloned()
            .collect();
        if !cacheable.is_empty() {
            let _ = remember_foreign_for_viewer(state, &scope, &cacheable);
        }
    }
    my_posts_view(state, &self_hex, &fetched)
}

/// ネットワーク同期を行わず、手元にある自分の投稿だけを返す(プロフィール画面の初期表示用)。
#[tauri::command(async)]
pub fn get_cached_my_posts(state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    cached_my_posts_core(&state)
}

pub(crate) fn cached_my_posts_core(state: &AppState) -> Result<Vec<PostInfo>, String> {
    let scope = ViewerScope::capture(state)?;
    let self_hex = scope.viewer_hex.clone();
    if !scope.is_current(state) {
        return Err(ACCOUNT_SWITCHED.into());
    }
    my_posts_view(state, &self_hex, &[])
}

fn my_posts_view(
    state: &AppState,
    self_hex: &str,
    fetched: &[CachedPost],
) -> Result<Vec<PostInfo>, String> {
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
    let mut agg = aggregate(&d, self_hex);
    for p in fetched.iter().chain(foreign.iter()) {
        if p.author_hex != self_hex {
            continue;
        }
        for t in p.refs.iter().filter_map(|r| r.strip_prefix(REF_DELETE)) {
            if t.split('.').next() == Some(self_hex) {
                agg.deleted.insert(identity_of_post_key(t));
            }
        }
    }
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut out: Vec<PostInfo> = d
        .timeline
        .iter()
        .filter(|p| p.author_hex == self_hex)
        .chain(foreign.iter().filter(|p| p.author_hex == self_hex))
        .chain(fetched.iter().filter(|p| p.author_hex == self_hex))
        .filter(|p| seen.insert((p.device_hex.clone(), p.id.clone())))
        .filter(|p| displayable(p, &agg))
        .filter_map(|p| crate::engine::moderation::visible_post_info(&d, p, self_hex, &agg))
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    Ok(out)
}

/// 手元(timeline / inbound / foreign)にある自分の投稿のキー位置。
fn collect_local_own_keys(
    d: &AppData,
    foreign: &std::collections::VecDeque<CachedPost>,
    author_hex: &str,
) -> HashSet<(String, u64)> {
    let mut have = HashSet::new();
    for p in d.timeline.iter().chain(d.inbound.iter()).chain(foreign.iter()) {
        if p.author_hex == author_hex {
            have.insert((p.device_hex.clone(), p.key_seq));
        }
    }
    have
}

fn local_own_post_keys(state: &AppState, author_hex: &str) -> Option<HashSet<(String, u64)>> {
    let d = state.app_data.lock().ok()?;
    let foreign = state.foreign_posts.lock().ok()?;
    Some(collect_local_own_keys(&d, &foreign, author_hex))
}

fn local_keys_vec(have: HashSet<(String, u64)>) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = have.into_iter().collect();
    v.sort_unstable();
    v
}

/// 自分のプロフィール用の過去投稿を返す(キャッシュが新しければ再利用し、
/// 無ければノードから取り直す)。戻り値: (過去投稿, 今回取り直したか)。
/// ネットワークに届かないときは None。
fn own_profile_history(state: &AppState, scope: &ViewerScope) -> Option<(Vec<CachedPost>, bool)> {
    let t = now();
    let cached = match state.own_profile_cache.lock() {
        Ok(cache) => match cache.as_ref() {
            Some(e) if e.gen == scope.gen && t.saturating_sub(e.at) < OWN_PROFILE_CACHE_SECS => {
                Some((e.at, e.posts.clone(), e.local_keys.clone()))
            }
            _ => None,
        },
        Err(_) => None,
    };
    if let Some((at, posts, local_keys)) = cached {
        if let Some(mut current) = local_own_post_keys(state, &scope.viewer_hex) {
            // キャッシュに入れた投稿は、あとで foreign キャッシュから消えても
            // キャッシュ側に残っているので監視しない。
            let cached_keys: HashSet<(String, u64)> =
                posts.iter().map(|p| (p.device_hex.clone(), p.key_seq)).collect();
            current.retain(|k| !cached_keys.contains(k));
            if local_keys.iter().all(|k| current.contains(k)) {
                if current.len() != local_keys.len() {
                    // 取得後に増えた自分の投稿(手元にだけある)も監視対象に加える。
                    // あとで押し出されて欠けたときに取り直せるように。
                    let next_keys = local_keys_vec(current);
                    if let Ok(mut cache) = state.own_profile_cache.lock() {
                        if let Some(e) = cache.as_mut() {
                            if e.gen == scope.gen && e.at == at {
                                e.local_keys = next_keys;
                            }
                        }
                    }
                }
                return Some((posts, false));
            }
        }
        // 取得時に手元にあった投稿が消えている(タイムラインの押し出し等)。
        // このキャッシュでは欠けたままになるので取り直す。
    }
    let fetched = fetch_own_profile_history(state, scope)?;
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == scope.gen {
        if let Ok(mut cache) = state.own_profile_cache.lock() {
            // ネットワーク待ちの間にアカウントが切り替わっていたら書かない。
            // 世代を持たせてあるので、切り替え直後に古い結果が入っても読み出しで捨てる。
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == scope.gen {
                // 不完全な取得(ノード途切れ・一部欠け)はキャッシュしない
                // (次のプロフィール表示で取り直す)。
                *cache = if fetched.incomplete {
                    None
                } else {
                    Some(OwnProfileCacheEntry {
                        gen: scope.gen,
                        at: t,
                        posts: fetched.posts.clone(),
                        local_keys: fetched.local_keys.clone(),
                    })
                };
            }
        }
    }
    Some((fetched.posts, true))
}

type OwnProfileDevice = ([u8; 16], HybridVerifyingKey, Option<u64>, Vec<u64>);

/// 著者の端末ごとに「最大キー連番 + 1」の見込みを集める(新しい側のキーを取るため)。
/// 同期位置・手元のキャッシュ・ブックマークから分かる範囲で。無い端末は載らない。
fn author_device_hints(
    d: &AppData,
    foreign: &std::collections::VecDeque<CachedPost>,
    author_hex: &str,
) -> HashMap<[u8; 16], u64> {
    let mut out: HashMap<[u8; 16], u64> = HashMap::new();
    let mut bump = |device_hex: &str, next_key: u64| {
        let Some(id) = hex_decode(device_hex)
            .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
        else {
            return;
        };
        let e = out.entry(id).or_insert(0);
        *e = (*e).max(next_key);
    };
    for c in &d.feed_cursors {
        if c.author_hex == author_hex {
            bump(&c.device_hex, c.next_key);
        }
    }
    for p in d.timeline.iter().chain(foreign.iter()) {
        if p.author_hex == author_hex {
            bump(&p.device_hex, p.key_seq.saturating_add(1));
        }
    }
    for b in &d.bookmarks {
        if let Some(k) = parse_post_key(&b.key) {
            if hex_encode(&k.author) == author_hex {
                bump(&hex_encode(&k.device), k.key_seq.saturating_add(1));
            }
        }
    }
    out
}

/// 端末のキー一覧を、新しい側を `window` 件ぶん覆う開始位置から列挙する。
/// `hint` は最大キー連番 + 1 の見込み。無ければ先頭から `pages` ページたどる。
/// (ノードの一覧は昇順で末尾からは取れないため、ヒントを使って末尾近くから読む)
fn list_newest_seqs(
    conns: &mut NodeConns,
    prefix: &[u8],
    hint: Option<u64>,
    window: usize,
    pages: usize,
) -> Option<Vec<u64>> {
    let start = hint
        .filter(|h| *h > 0)
        .map(|h| h.saturating_sub(window as u64))
        .unwrap_or(0);
    conns.list_seqs(prefix, start, pages)
}

/// 自分の過去投稿の取得結果。
pub(crate) struct OwnProfileHistory {
    pub(crate) posts: Vec<CachedPost>,
    /// 取得時に手元にあった自分の投稿キー位置(ネットワーク取得から外したもの)。
    local_keys: Vec<(String, u64)>,
    /// ノードの応答が途切れた・一部を確かめられなかった。
    incomplete: bool,
}

/// ノードに保管された自分の投稿(有効な端末・引退端末の許可連番)をバッチ取得し、
/// 署名を検証して返す。ローカルのタイムラインキャッシュから押し出された投稿も含む。
pub(crate) fn fetch_own_profile_history(state: &AppState, scope: &ViewerScope) -> Option<OwnProfileHistory> {
    let acc = hex_to_account(&scope.viewer_hex)?;
    let own = own_node_addrs(state);
    let (own_device_id, own_feed_seq) = with_same_client(state, scope.gen, |c| {
        Ok((c.account().device().device_id(), c.feed_sequence().0))
    })
    .ok()?;
    let (nodes, route, mut hints, local_have) = {
        let d = state.app_data.lock().ok()?;
        let foreign = state.foreign_posts.lock().ok()?;
        let hints = author_device_hints(&d, &foreign, &scope.viewer_hex);
        // 既に手元(timeline / inbound / foreign)にある自分の投稿のキー位置。
        // これらは取得し直して署名検証しなくても表示できるので、ネットワーク取得から外す。
        let have = collect_local_own_keys(&d, &foreign, &scope.viewer_hex);
        (search_nodes(&d, &own), scope.route, hints, have)
    };
    if nodes.is_empty() {
        return None;
    }
    let mut conns = NodeConns::new(state, &nodes, route);
    let list = device_vk(state, &mut conns, &acc).filter(|l| now() < l.expires_at)?;
    let mut targets: Vec<([u8; 16], HybridVerifyingKey, Option<u64>)> = list
        .devices
        .iter()
        .take(MAX_DEVICES_PER_AUTHOR)
        .filter_map(|d| {
            HybridVerifyingKey::from_bytes(&d.verify_key)
                .ok()
                .map(|vk| (d.device_id, vk, None))
        })
        .collect();
    for r in list
        .retired_devices
        .iter()
        .take(kamelio_core::objects::MAX_RETIRED_DEVICES)
    {
        if r.max_sequence_exclusive == 0 || targets.iter().any(|(id, _, _)| *id == r.device_id) {
            continue;
        }
        if let Ok(vk) = HybridVerifyingKey::from_bytes(&r.verify_key) {
            targets.push((r.device_id, vk, Some(r.max_sequence_exclusive)));
        }
    }
    if targets.is_empty() {
        return None;
    }
    // 自分の現役端末は次に使う連番 = 最後に置いたキー連番、引退端末は許可連番が上限。
    let own_next = own_feed_seq.saturating_add(1);
    {
        let e = hints.entry(own_device_id).or_insert(0);
        *e = (*e).max(own_next);
    }
    for (device_id, _, max_seq) in &targets {
        if let Some(m) = max_seq {
            let e = hints.entry(*device_id).or_insert(0);
            *e = (*e).max(m.saturating_add(1));
        }
    }
    // 端末数が多いときも取得キーの総量を有界にする(各端末の新しい方から均等に取る)。
    let per_device =
        (OWN_PROFILE_MAX_KEYS / targets.len()).clamp(1, OWN_PROFILE_SEQS_PER_DEVICE);
    let mut device_seqs: Vec<OwnProfileDevice> = Vec::new();
    for (device_id, vk, max_seq) in targets {
        let prefix = [&acc[..], &device_id[..]].concat();
        let hint = hints.get(&device_id).copied();
        let Some(seqs) = list_newest_seqs(&mut conns, &prefix, hint, per_device, MAX_LIST_PAGES)
        else {
            continue;
        };
        device_seqs.push((device_id, vk, max_seq, seqs));
    }
    if device_seqs.is_empty() {
        return None;
    }
    let mut verify: HashMap<[u8; 16], (HybridVerifyingKey, Option<u64>)> = HashMap::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for (device_id, vk, max_seq, mut seqs) in device_seqs {
        seqs.sort_unstable();
        seqs.dedup();
        let device_hex = hex_encode(&device_id);
        for &seq in seqs.iter().rev().take(per_device) {
            if local_have.contains(&(device_hex.clone(), seq)) {
                continue;
            }
            keys.push(kamelio_client::social::post_key(&acc, &device_id, seq));
        }
        verify.insert(device_id, (vk, max_seq));
    }
    if keys.is_empty() {
        return Some(OwnProfileHistory {
            posts: Vec::new(),
            local_keys: local_keys_vec(local_have),
            incomplete: false,
        });
    }
    let key_verify = |key: &[u8], bytes: &[u8]| -> Option<CachedPost> {
        if key.len() != 56 {
            return None;
        }
        let mut author = [0u8; 32];
        author.copy_from_slice(&key[..32]);
        if author != acc {
            return None;
        }
        let mut device = [0u8; 16];
        device.copy_from_slice(&key[32..48]);
        let (vk, max_seq) = verify.get(&device)?;
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&key[48..56]);
        let seq = u64::from_be_bytes(seq_bytes);
        let obj = SignedObject::<PublicPost>::decode_envelope(bytes).ok()?;
        obj.verify(vk).ok()?;
        if obj.payload.author_id != author
            || obj.payload.device_id != device
            || max_seq.is_some_and(|m| obj.payload.device_sequence >= m)
            || !key_matches(seq, &obj.payload)
        {
            return None;
        }
        Some(to_cached(seq, &obj.payload))
    };
    let (posts, incomplete) = conns.fetch_objects_verified(
        kamelio_net::protocol::objkind::POST,
        &keys,
        &key_verify,
    );
    if posts.is_empty() && incomplete {
        return None;
    }
    Some(OwnProfileHistory {
        posts: posts.into_values().collect(),
        local_keys: local_keys_vec(local_have),
        incomplete,
    })
}

/// 自分がいいねした投稿(手元にあるものだけ)。
#[tauri::command(async)]
pub fn liked_posts(state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    liked_posts_core(&state)
}

pub(crate) fn liked_posts_core(state: &AppState) -> Result<Vec<PostInfo>, String> {
    let self_hex = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
    let mut out = Vec::new();
    for k in d.my_like_ops.iter().filter(|o| o.on).map(|o| &o.target) {
        if let Some(p) = find_cached(&d, &foreign, k) {
            if !displayable(&p, &agg) {
                continue;
            }
            if let Some(info) =
                crate::engine::moderation::visible_post_info(&d, &p, &self_hex, &agg)
            {
                out.push(info);
            }
        }
    }
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    Ok(out)
}

fn find_cached_full(
    d: &AppData,
    foreign: &std::collections::VecDeque<CachedPost>,
    key: &str,
) -> Option<(CachedPost, bool)> {
    let k = parse_post_key(key)?;
    let id = hex_encode(&k.post_id);
    let author = hex_encode(&k.author);
    let device = hex_encode(&k.device);
    // 同一の投稿が複数のキャッシュに入っていることがある。そのとき poll の
    // 確定している方を優先する — 先に見つかった古い方(旧版の保存分で poll
    // 不明)を返すと、取り直して表示した poll に投票できない。
    let mut first: Option<CachedPost> = None;
    let mut determinate: Option<CachedPost> = None;
    for p in d.timeline.iter().chain(d.inbound.iter()).chain(foreign.iter()) {
        if p.id != id || p.author_hex != author || (p.device_hex != device && !p.device_hex.is_empty()) {
            continue;
        }
        if first.is_none() {
            first = Some(p.clone());
        }
        if p.poll.is_some() || p.poll_known {
            determinate = Some(p.clone());
            break;
        }
    }
    // ブックマークの写し。確定済みのブックマークは未確定のタイムライン写しより
    // 優先する(オフラインでも確定済みの poll に投票できるように)。
    let bookmark = d
        .bookmarks
        .iter()
        .find(|b| {
            parse_post_key(&b.key).is_some_and(|bk| {
                bk.post_id == k.post_id && bk.author == k.author && bk.device == k.device
            })
        })
        .map(|b| {
            let (device, key_seq) = parse_post_key(&b.key)
                .map(|bk| (bk.device, bk.key_seq))
                .unwrap_or((k.device, k.key_seq));
            (
                CachedPost {
                    id: id.clone(),
                    author_hex: author.clone(),
                    device_hex: hex_encode(&device),
                    body: b.body.clone(),
                    at: b.at,
                    created_at: b.created_at,
                    key_seq,
                    device_sequence: b.device_sequence,
                    refs: b.atts.iter().map(|a| format!("{REF_ATT}{a}")).collect(),
                    cw: None,
                    poll: b.poll.clone(),
                    poll_known: b.poll_known,
                },
                b.poll.is_none() && !b.poll_known,
            )
        });
    let mark = |p: CachedPost| {
        // 以前の版が保存したキャッシュは poll の有無が未定。確定扱いせず、
        // 投票の対象確認ではネットワークから取り直す(取り直せなければ未確認)。
        let indeterminate = p.poll.is_none() && !p.poll_known;
        (p, indeterminate)
    };
    if let Some(p) = determinate {
        return Some(mark(p));
    }
    // 確定済みのブックマークは未確定のキャッシュ写しに優先する。
    if let Some((bp, false)) = bookmark.clone() {
        return Some((bp, false));
    }
    if let Some(p) = first {
        return Some(mark(p));
    }
    bookmark
}

fn find_cached(
    d: &AppData,
    foreign: &std::collections::VecDeque<CachedPost>,
    key: &str,
) -> Option<CachedPost> {
    find_cached_full(d, foreign, key).map(|(p, _)| p)
}

fn remember_foreign(state: &AppState, posts: &[CachedPost]) {
    if let Ok(mut f) = state.foreign_posts.lock() {
        for p in posts {
            if !f
                .iter()
                .any(|x| x.id == p.id && x.author_hex == p.author_hex && x.device_hex == p.device_hex)
            {
                f.push_back(p.clone());
            }
        }
        while f.len() > MAX_FOREIGN_POSTS {
            f.pop_front();
        }
    }
}

/// ネットワーク取得した投稿をキャッシュに入れる前の世代確認。
/// 操作の開始時のアカウントと現在のアカウントが違うなら結果を捨てる。
fn remember_foreign_for_viewer(
    state: &AppState,
    scope: &ViewerScope,
    posts: &[CachedPost],
) -> Result<(), String> {
    if posts.is_empty() {
        return Ok(());
    }
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if !scope.is_current(state) {
        return Err(ACCOUNT_SWITCHED.into());
    }
    remember_foreign(state, posts);
    Ok(())
}

/// 「みんなの投稿」の最新ページ取得結果(キャッシュ投入・通知・Vault 永続化)を、
/// 世代の再確認と同じ persist_lock critical section で確定する。
/// 過去ページ(`before` あり)や検索結果では通知を作らない(古い投稿を見返しただけで
/// 古い反応が新しい通知として出ないように)。`mark_public_sync` は最新ページのときだけ true。
fn record_public_page_results(
    state: &AppState,
    scope: &ViewerScope,
    posts: &[CachedPost],
    mark_public_sync: bool,
) -> Result<(), String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if !scope.is_current(state) {
        return Err(ACCOUNT_SWITCHED.into());
    }
    remember_foreign(state, posts);
    let added = with_app_data(state, |d| {
        if !mark_public_sync {
            return false;
        }
        let before = d.notif_rev;
        notify_from_posts(d, &scope.viewer_hex, posts);
        d.notif_rev != before
    })?;
    if added {
        crate::persist_vault_locked(state)?;
    }
    if mark_public_sync {
        LAST_PUBLIC_SYNC.store(now(), std::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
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
    publish_post_with(state, body, refs, None, None, &[]).map(|p| p.cached)
}

#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn publish_poll_post_core(
    state: &AppState,
    body: &str,
    poll: kamelio_core::objects::Poll,
) -> Result<CachedPost, String> {
    publish_post_with_impl(
        state,
        body,
        Vec::new(),
        None,
        None,
        &[],
        None,
        None,
        || {},
        None,
        Some(poll),
    )?
    .map(|p| p.cached)
    .ok_or_else(|| "post suppressed".into())
}

/// 配布・通知の途中の投稿のキー(ポーリングの配り直しが同じ投稿を重ねて配らないように)。
fn in_flight() -> &'static std::sync::Mutex<HashSet<String>> {
    static F: std::sync::OnceLock<std::sync::Mutex<HashSet<String>>> = std::sync::OnceLock::new();
    F.get_or_init(|| std::sync::Mutex::new(HashSet::new()))
}

/// 配布を始める(既に誰かが配っていたら false)。
pub(crate) fn begin_in_flight(key: &str) -> bool {
    in_flight()
        .lock()
        .map(|mut s| s.insert(key.to_string()))
        .unwrap_or(false)
}

pub(crate) fn end_in_flight(key: &str) {
    if let Ok(mut s) = in_flight().lock() {
        s.remove(key);
    }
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
fn distribute_to(state: &AppState, nodes: &[String], job: &PostDistribution, route: NetRoute) -> usize {
    let one = |addr: &String| -> bool {
        connect_node(state, addr, route)
            .ok()
            .map(|mut conn| {
                Client::distribute_post(
                    &mut conn,
                    &job.account,
                    &job.device,
                    job.seq,
                    &job.bytes,
                    job.expires,
                )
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
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or(false))
                .filter(|ok| *ok)
                .count()
        })
    }
}

type PostLocalUpdate = Box<dyn FnOnce(&mut AppData, &CachedPost)>;
/// 確定直前の状態検査(永続化ロックの内側で評価する)。
/// false なら投稿を作らず no-op 成功とする。
type PostLocalCheck = Box<dyn FnOnce(&AppData) -> bool>;

/// 投稿を確定(永続化)してから配布する。
///
/// 配布は直通で届くノードへ並行して行い、1 つでも置けたらすぐ返す。Tor 経由のノード
/// (.onion・strict モード)は準備と接続に数十秒〜数分かかることがあるので、`app` が
/// あれば裏で続ける(以前は全ノードを 1 つずつ待っていたため、投稿ボタンを押してから
/// 長く待たされた — 2026-12-07)。直通で 1 つも置けなかったときだけ Tor の分を待つ。
/// 置けなかった分も自分の投稿の定期的な置き直し(`republish_maybe`)で後から届く。
///
/// 確定後、投稿が触れた相手(返信先・引用元・いいね先の著者、メンションした相手)に
/// 反応の通知を送る(フォローしていない相手にも届くように)。
///
/// Err は確定していない(やり直してよい)ことを表す。確定した後に配布だけが失敗した
/// 場合は Ok で `distributed: false` を返す(やり直すと同じ内容の投稿が二重になる)。
///
/// `expect_gen` は操作を始めたときのアカウントの世代。途中で切り替わっていたら確定しない
/// (元のアカウントの投稿キーなどを別のアカウントの連鎖に署名して出すと、2 つのアカウントの
/// 結びつきが分かる)。`extra_targets` は参照から求まらない通知先(削除の通知など)。
pub(crate) fn publish_post_with(
    state: &AppState,
    body: &str,
    refs: Vec<String>,
    app: Option<&tauri::AppHandle>,
    expect_gen: Option<u64>,
    extra_targets: &[AccountId],
) -> Result<Published, String> {
    publish_post_with_impl(
        state,
        body,
        refs,
        app,
        expect_gen,
        extra_targets,
        None,
        None,
        || {},
        None,
        None,
    )?
    .ok_or_else(|| "post suppressed".to_string())
}

/// CW つき公開投稿。
#[allow(clippy::too_many_arguments)]
#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn publish_post_with_cw(
    state: &AppState,
    body: &str,
    refs: Vec<String>,
    app: Option<&tauri::AppHandle>,
    expect_gen: Option<u64>,
    cw: Option<String>,
) -> Result<Published, String> {
    publish_post_with_impl(
        state,
        body,
        refs,
        app,
        expect_gen,
        &[],
        None,
        None,
        || {},
        cw,
        None,
    )?
    .ok_or_else(|| "post suppressed".to_string())
}

#[allow(clippy::too_many_arguments)]
fn publish_post_with_impl(
    state: &AppState,
    body: &str,
    refs: Vec<String>,
    app: Option<&tauri::AppHandle>,
    expect_gen: Option<u64>,
    extra_targets: &[AccountId],
    local_check: Option<PostLocalCheck>,
    local_update: Option<PostLocalUpdate>,
    before_critical: impl FnOnce(),
    cw: Option<String>,
    poll: Option<kamelio_core::objects::Poll>,
) -> Result<Option<Published>, String> {
    let own = own_node_addrs(state);
    // リンク直後の新端末など、この端末自身がまだ一度も端末リストを公開できていない場合は
    // 投稿の前に公開を試みる(公開できていないと他の利用者からこの端末の投稿が検証できない)。
    let need_id_publish = {
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        expect_gen.is_none_or(|g| g == gen)
            && state
                .app_data
                .lock()
                .map(|d| d.own_dl_published == 0 && !d.profile_name.is_empty() && !d.device_revoked)
                .unwrap_or(false)
    };
    if need_id_publish {
        let _ = publish_identity_core(state, None);
    }
    let now = now();
    let (post_bytes, cached, account, device, seq, gen, nodes, targets, flying, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        if expect_gen.is_some_and(|g| g != gen) {
            return Err(ACCOUNT_SWITCHED.into());
        }
        // ノード・可視性はこのアカウントの設定から(世代を確かめた後、同じロックの下で読む)。
        let (nodes, revoked, visibility, route) =
            state
                .app_data
                .lock()
                .map_err(|_| "lock poisoned")
                .map(|d| {
                    (
                        effective_nodes(&d, &own),
                        d.device_revoked,
                        listed_visibility(&d, body, &refs),
                        NetRoute::from_data(&d),
                    )
                })?;
        if revoked {
            return Err("device revoked".into());
        }
        if nodes.is_empty() {
            return Err("no nodes configured".into());
        }
        // ローカル状態に依存する操作(反応など)は、確定トランザクションと同じ
        // persist_lock の内側で再検査する。ロックの外での事前判定だけだと、
        // 並んだ 2 つの操作がどちらも古い状態を見て mutation に進みうる。
        if let Some(check) = local_check {
            let proceed = with_app_data(state, |d| check(d))?;
            if !proceed {
                return Ok(None);
            }
        }
        before_critical();
        let (bytes, cached, account, device, seq) = with_same_client(state, gen, |c| {
            let bytes = c
                .publish_post_with_refs_cw_poll(
                    body,
                    visibility,
                    refs.clone(),
                    cw.as_deref(),
                    poll.clone(),
                    now,
                )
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
                created_at: obj.payload.created_at,
                key_seq: seq,
                device_sequence: obj.payload.device_sequence,
                refs: sanitize_refs(&obj.payload.attachment_refs),
                cw: sanitize_cw(obj.payload.cw.as_deref()),
                poll: obj.payload.poll.clone(),
                poll_known: true,
            };
            Ok((bytes, cached, account, device, seq))
        })?;
        let mut targets = notice_targets(&cached);
        for t in extra_targets {
            if *t != account && !targets.contains(t) {
                targets.push(*t);
            }
        }
        let target_hex: Vec<String> = targets.iter().map(|a| hex_encode(a)).collect();
        with_app_data(state, |d| {
            d.timeline.insert(0, cached.clone());
            trim_timeline(&mut d.timeline, &cached.author_hex);
            media::remember_own_attachments(d, &atts_of(&refs));
            // 配布と通知が済むまで、投稿そのものを待ち行列に残す(どこにも置けないまま
            // 終わると、手元にしか無い投稿は二度と配られず、通知も出ない)。
            extras::queue_pending_post(
                d,
                extras::PendingPost {
                    key: cached_key(&cached),
                    bytes: bytes.clone(),
                    targets: target_hex,
                    at: now,
                    placed: false,
                },
            );
            // 反応状態などのローカル更新も同じ永続化トランザクションに載せる。
            // ここまで来た後は配布の成否でロールバックしない(投稿連鎖と状態が分かれない)。
            if let Some(update) = local_update {
                update(d, &cached);
            }
        })?;
        // 連鎖状態を先に永続化する。失敗したら配布しない。
        crate::persist_vault_locked(state)?;
        // 配布中の印は同じロックの下でつける(ポーリングの配り直しは待ち行列をこのロックの
        // 下で読むので、印より前に読まれて重ねて配られることがない)。
        let flying = begin_in_flight(&cached_key(&cached));
        (
            bytes, cached, account, device, seq, gen, nodes, targets, flying, route,
        )
    };
    let key = cached_key(&cached);
    if ensure_generation_current(state, gen).is_err() {
        if flying {
            end_in_flight(&key);
        }
        // 投稿・ローカル更新は既に確定して pending_posts に載っている。Err は
        // 「未確定」だけを表す契約なので、ここは Err にせず未配布として返し、
        // 配布は pending の flush に任せる(呼び出し側の再試行で二重投稿しない)。
        return Ok(Some(Published {
            cached,
            distributed: false,
            bytes: post_bytes,
        }));
    }
    if !flying {
        // 既に配り直しが扱っている(そちらが配布と通知を済ませて待ち行列から外す)。
        return Ok(Some(Published {
            cached,
            distributed: false,
            bytes: post_bytes,
        }));
    }
    let job = PostDistribution {
        account,
        device,
        seq,
        bytes: post_bytes.clone(),
        expires: now + OBJECT_TTL_SECS,
    };
    let (via_tor, direct): (Vec<String>, Vec<String>) =
        nodes.into_iter().partition(|a| routes_via_tor(route, a));
    let mut distributed = distribute_to(state, &direct, &job, route);
    if !via_tor.is_empty() {
        match app {
            Some(app) if distributed > 0 => {
                let app = app.clone();
                let job = job.clone();
                crate::platform::spawn("kamelio-post-tor", move || {
                    use tauri::Manager;
                    let state = app.state::<AppState>();
                    for addr in &via_tor {
                        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
                            break;
                        }
                        let _ = distribute_to(&state, std::slice::from_ref(addr), &job, route);
                    }
                });
            }
            _ => distributed += distribute_to(state, &via_tor, &job, route),
        }
    }
    if distributed == 0 {
        // 待ち行列に残したので、ポーリングの度に配布と通知をやり直す(flush_pending_posts)。
        end_in_flight(&key);
        return Ok(Some(Published {
            cached,
            distributed: false,
            bytes: post_bytes,
        }));
    }
    // 投稿がノードに置けてから知らせる(相手はノードから取って確かめる)。通知を送り終えたら
    // 待ち行列から外す(送る前に落ちたら、次のポーリングで配布からやり直す)。
    let flight_key = key.clone();
    let finish = move |state: &AppState| {
        let failed = send_notices(state, gen, &targets, &key);
        extras::settle_pending_post(state, gen, &key, &failed);
        if !failed.is_empty() {
            retry_later(&key);
        }
        end_in_flight(&key);
    };
    match app {
        Some(app) => {
            let app = app.clone();
            let spawned = crate::platform::spawn("kamelio-notice", move || {
                use tauri::Manager;
                let state = app.state::<AppState>();
                finish(&state);
            });
            if !spawned {
                // 後始末のスレッドを作れなかった。待ち行列に残っているので、ポーリングに任せる。
                end_in_flight(&flight_key);
            }
        }
        None => finish(state),
    }
    Ok(Some(Published {
        cached,
        distributed: true,
        bytes: post_bytes,
    }))
}

/// 配布できていない自分の投稿(待ち行列)を配り直し、置けたものの通知を送る。
/// ポーリングの後に裏のスレッドから呼ぶ(Tor の接続待ちで受信を止めない)。削除した投稿は
/// 配らずに外す。解除された端末は配らない。同時に 1 つだけ動く。
///
/// 直通のノードに置けたら通知を送り、Tor 経由のノードへは最後にまとめて置く(通知を
/// Tor の接続待ちで遅らせない)。直通のノードに置けなかったときだけ Tor の分を待つ。
pub(crate) fn flush_pending_posts(state: &AppState) {
    static RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    struct Running;
    impl Drop for Running {
        fn drop(&mut self) {
            RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    if RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let _running = Running;
    let own = own_node_addrs(state);
    let Ok((gen, nodes, pending, deleted, revoked, route)) =
        state.persist_lock.lock().map_err(|_| ()).and_then(|_p| {
            let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
            state
                .app_data
                .lock()
                .map(|d| {
                    (
                        gen,
                        effective_nodes(&d, &own),
                        d.pending_posts.clone(),
                        extras::own_deleted_keys(&d),
                        d.device_revoked,
                        NetRoute::from_data(&d),
                    )
                })
                .map_err(|_| ())
        })
    else {
        return;
    };
    if revoked || pending.is_empty() || nodes.is_empty() {
        return;
    }
    let all_nodes = nodes.clone();
    let (via_tor, direct): (Vec<String>, Vec<String>) =
        nodes.into_iter().partition(|a| routes_via_tor(route, a));
    let mut tor_later: Vec<PostDistribution> = Vec::new();
    // 置けた削除の投稿(元の投稿を削除の印で置き換える。ノードは削除の投稿を確かめてから印を受け付ける)。
    let mut markers: Vec<(String, Vec<u8>)> = Vec::new();
    let mut done: Vec<String> = Vec::new();
    let now = now();
    // この回はどこにも置けなかった(つながらないときに毎回すべての投稿で接続を試さない)。
    // 置けた投稿の通知の送り直し・片付けは続ける。
    let mut cannot_place = false;
    for p in &pending {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return;
        }
        let Some(k) = parse_post_key(&p.key) else {
            done.push(p.key.clone());
            continue;
        };
        // 削除の照合は同一性で(表記の違う削除に配布の再開がすれ違わないように)。
        let pid = identity_of_post_key(&p.key);
        if deleted.iter().any(|x| identity_of_post_key(x) == pid) {
            done.push(p.key.clone());
            continue;
        }
        // どのノードにも置けないまま期限を過ぎたもの(キーを先に塞がれた・拒否され続ける)は諦める
        // (連鎖には確定しており、読む側は欠落として越える)。
        if !p.placed && now.saturating_sub(p.at) >= extras::PENDING_POST_SECS {
            done.push(p.key.clone());
            continue;
        }
        // 前回置けなかった・通知を送れなかったものは間隔を空ける(1 件が置けないままでも、後ろの
        // 投稿の配布と通知を止めない)。
        if !retry_due(&p.key) {
            continue;
        }
        if !p.placed && cannot_place {
            continue;
        }
        // 投稿した直後の配布・通知がまだ続いている(そちらが済ませて外す)。
        if !begin_in_flight(&p.key) {
            continue;
        }
        // 印をつけたら待ち行列を読み直す。最初に写した後で、投稿した直後の配布・通知が済んで
        // 外していたら(または置けた・通知先が変わっていたら)、写しのまま配り直すと投稿と通知が
        // 二重になる。印は待ち行列に入れたのと同じ persist_lock の下でつけるので、ここで読んだ
        // 中身が最新。
        let fresh = state.persist_lock.lock().ok().and_then(|_p| {
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
                return None;
            }
            state
                .app_data
                .lock()
                .ok()
                .and_then(|d| d.pending_posts.iter().find(|x| x.key == p.key).cloned())
        });
        let Some(p) = fresh else {
            end_in_flight(&p.key);
            continue;
        };
        if !p.placed {
            let job = PostDistribution {
                account: k.author,
                device: k.device,
                seq: k.key_seq,
                bytes: p.bytes.clone(),
                expires: now + OBJECT_TTL_SECS,
            };
            let mut placed = distribute_to(state, &direct, &job, route);
            if placed == 0 {
                placed = distribute_to(state, &via_tor, &job, route);
            } else if !via_tor.is_empty() {
                tor_later.push(job);
            }
            if placed == 0 {
                // どこにも置けない(つながらないか、この投稿だけが拒否される)。この投稿は間隔を空け、
                // まだ置いていない残りは次のポーリングで(つながらないときに毎回すべてを試さない)。
                // 置けた投稿の通知と片付けはこの回のうちに続ける。
                retry_later(&p.key);
                end_in_flight(&p.key);
                cannot_place = true;
                continue;
            }
        }
        // 削除の投稿は置けた後も印の置き換えをやり直す(印の前にクラッシュ・切り替えで
        // 中断していた場合に、通知待ちの間に印が置かれないままにならないように)。
        if !deleted_node_keys(&p.bytes).is_empty() {
            markers.push((p.key.clone(), p.bytes.clone()));
        }
        let targets: Vec<AccountId> = p.targets.iter().filter_map(|h| hex_to_account(h)).collect();
        let failed = send_notices(state, gen, &targets, &p.key);
        extras::settle_pending_post(state, gen, &p.key, &failed);
        if !failed.is_empty() {
            retry_later(&p.key);
        }
        end_in_flight(&p.key);
    }
    extras::finish_pending_posts(state, gen, &done);
    for (key, bytes) in &markers {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return;
        }
        for nk in deleted_node_keys(bytes) {
            extras::overwrite_with_marker(
                state,
                &all_nodes,
                &nk,
                Some((key.as_str(), bytes.as_slice())),
                route,
            );
        }
    }
    for job in &tor_later {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return;
        }
        let _ = distribute_to(state, &via_tor, job, route);
    }
}

/// 確定した投稿。
pub(crate) struct Published {
    pub cached: CachedPost,
    /// 1 つ以上のノードに置けたか。
    pub distributed: bool,
    /// 署名済みの投稿(ノードに置く中身)。
    pub bytes: Vec<u8>,
}

/// 署名済みの投稿が削除する自分の投稿のノード上のキー(`dl:` の参照のうち著者自身のもの)。
pub(crate) fn deleted_node_keys(bytes: &[u8]) -> Vec<Vec<u8>> {
    let Ok(obj) = SignedObject::<PublicPost>::decode_envelope(bytes) else {
        return Vec::new();
    };
    let author = obj.payload.author_id;
    obj.payload
        .attachment_refs
        .iter()
        .filter_map(|r| r.strip_prefix(REF_DELETE))
        .filter_map(parse_post_key)
        .filter(|k| k.author == author)
        .map(|k| kamelio_client::social::post_key(&k.author, &k.device, k.key_seq))
        .collect()
}

/// 反応の通知を送る相手(自分以外、重複なし)。
pub(crate) fn notice_targets(p: &CachedPost) -> Vec<AccountId> {
    let mut out: Vec<AccountId> = Vec::new();
    let mut add = |hex: &str| {
        if hex != p.author_hex {
            if let Some(a) = hex_to_account(hex) {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
        }
    };
    for r in &p.refs {
        for pre in [
            REF_REPLY,
            REF_REPOST,
            REF_UNREPOST,
            REF_LIKE,
            REF_UNLIKE,
            REF_VOTE,
        ] {
            if let Some(t) = r.strip_prefix(pre) {
                if let Some(author) = t.split('.').next() {
                    add(author);
                }
            }
        }
        if let Some(a) = r.strip_prefix(REF_MENTION) {
            add(a);
        }
    }
    out
}

/// 反応の通知を相手ごとに送り、送れなかった相手を返す(失敗しても投稿は確定している)。
/// `gen` は投稿を確定したときのアカウントの世代(切り替わっていたら送らない)。
pub(crate) fn send_notices(
    state: &AppState,
    gen: u64,
    targets: &[AccountId],
    key: &str,
) -> Vec<AccountId> {
    let targets = &targets[..targets.len().min(MAX_MENTIONS + 2)];
    let mut failed = Vec::new();
    for (i, t) in targets.iter().enumerate() {
        let meta = AppMeta {
            notice: Some(key.to_string()),
            ..Default::default()
        };
        match send_app_meta(state, gen, t, meta, SendPolicy::Normal) {
            Ok(MetaSendOutcome::Sent) => {}
            Ok(MetaSendOutcome::NotSendable) => failed.push(*t),
            Err(e) if e == ACCOUNT_SWITCHED => {
                failed.extend_from_slice(&targets[i..]);
                return failed;
            }
            Err(_) => failed.push(*t),
        }
    }
    failed
}

/// 置けなかった投稿を配り直す・送れなかった通知を知らせ直すまでの秒数。
const PENDING_RETRY_SECS: u64 = 15 * 60;

fn notice_retry_at() -> &'static std::sync::Mutex<HashMap<String, u64>> {
    static R: std::sync::OnceLock<std::sync::Mutex<HashMap<String, u64>>> =
        std::sync::OnceLock::new();
    R.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// 置けなかった・通知を送れなかった投稿の次の試し直しを `PENDING_RETRY_SECS` 後にする
/// (プロセス内だけ。再起動後は最初のポーリングで試す)。
fn retry_later(key: &str) {
    if let Ok(mut m) = notice_retry_at().lock() {
        if m.len() >= 4 * extras::MAX_PENDING_POSTS {
            m.clear();
        }
        m.insert(key.to_string(), now() + PENDING_RETRY_SECS);
    }
}

fn retry_due(key: &str) -> bool {
    notice_retry_at()
        .lock()
        .map(|m| m.get(key).is_none_or(|at| now() >= *at))
        .unwrap_or(true)
}

/// 投票の作成入力。期限は作成時刻からの日数(UI は 1/3/7 日)。
#[derive(Clone, serde::Deserialize)]
pub struct PollDraft {
    pub options: Vec<String>,
    pub days: u64,
    pub multi: bool,
}

/// 公開投稿(返信・添付つき)。
#[tauri::command(async)]
#[allow(clippy::too_many_arguments)]
pub fn publish_post_cmd(
    content: String,
    attachments: Option<Vec<String>>,
    alt_texts: Option<Vec<String>>,
    reply_to: Option<String>,
    quote_of: Option<String>,
    mentions: Option<Vec<String>>,
    cw: Option<String>,
    poll: Option<PollDraft>,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<PostInfo, String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let body = content.trim();
    let atts = attachments.unwrap_or_default();
    let quote = quote_of.as_deref().map(str::trim).filter(|q| !q.is_empty());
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
    // 引用リポスト(本文つきの rp:)。
    if let Some(q) = quote {
        parse_post_key(q).ok_or("bad post key")?;
        refs.push(format!("{REF_REPOST}{}", q.to_ascii_lowercase()));
    }
    refs.extend(atts.iter().map(|a| format!("{REF_ATT}{a}")));
    if let Some(alts) = alt_texts {
        for (i, alt) in alts.into_iter().take(atts.len()).enumerate() {
            if let Some(r) = build_alt_ref(i, &alt) {
                refs.push(r);
            }
        }
    }
    let mut ms: Vec<String> = Vec::new();
    for m in mentions.unwrap_or_default() {
        let m = m.trim().to_ascii_lowercase();
        hex_to_account(&m).ok_or("bad mention")?;
        if !ms.contains(&m) {
            ms.push(m);
        }
    }
    if ms.len() > MAX_MENTIONS {
        return Err(format!("メンションは {MAX_MENTIONS} 人までです"));
    }
    refs.extend(ms.iter().map(|m| format!("{REF_MENTION}{m}")));
    let cw = cw
        .map(|x| {
            x.trim()
                .chars()
                .take(crate::engine::MAX_MOD_CW_CHARS)
                .collect::<String>()
        })
        .filter(|x| !x.is_empty());
    let poll = match poll {
        None => None,
        Some(d) => {
            if refs
                .iter()
                .any(|r| r.starts_with(REF_REPLY) || r.starts_with(REF_REPOST))
            {
                return Err("返信・引用には投票を付けられません".into());
            }
            let options: Vec<String> = d.options.iter().map(|o| o.trim().to_string()).collect();
            let candidate = kamelio_core::objects::Poll {
                options,
                end: now().saturating_add(d.days.saturating_mul(86400)),
                multi: d.multi,
            };
            if !(1..=14).contains(&d.days) || !candidate.valid_at(now()) {
                return Err("投票の選択肢・期限が正しくありません".into());
            }
            Some(candidate)
        }
    };
    let published = publish_post_with_impl(
        &state,
        body,
        refs,
        Some(&app),
        Some(gen),
        &[],
        None,
        None,
        || {},
        cw,
        poll,
    )?
    .ok_or_else(|| "post suppressed".to_string())?;
    let cached = published.cached;
    let self_hex = cached.author_hex.clone();
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    let mut info = crate::engine::moderation::visible_post_info(&d, &cached, &self_hex, &agg)
        .unwrap_or_else(|| post_info(&d, &cached, &self_hex, &agg));
    info.undelivered = !published.distributed;
    Ok(info)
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

/// 投票する。終了前だけ。同じ選択の重複投稿は確定直前の検査で省く。
#[tauri::command(async)]
#[allow(dead_code)]
pub fn vote_post(
    key: String,
    choices: Vec<u32>,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    vote_post_with(&state, key, choices, Some(&app))
}

#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn vote_post_core(
    state: &AppState,
    key: String,
    choices: Vec<u32>,
) -> Result<(), String> {
    vote_post_with(state, key, choices, None)
}

#[allow(dead_code)]
fn vote_post_with(
    state: &AppState,
    key: String,
    choices: Vec<u32>,
    app: Option<&tauri::AppHandle>,
) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let key = key.trim().to_ascii_lowercase();
    parse_post_key(&key).ok_or("bad post key")?;
    let (target, incomplete) = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
        find_cached_full(&d, &foreign, &key).ok_or("post not found")?
    };
    if incomplete {
        return Err("post not found".into());
    }
    let poll = target.poll.clone().ok_or("poll not found")?;
    let mut choices = choices;
    choices.sort_unstable();
    choices.dedup();
    if !vote_choices_valid(&poll, &choices) {
        return Err("投票の選択が正しくありません".into());
    }
    if now() > poll.end {
        return Err("投票は終了しています".into());
    }
    let end = poll.end;
    let canonical_key = cached_key(&target);
    let mutation_key = canonical_key.clone();
    let check_key = canonical_key.clone();
    let check_poll = poll.clone();
    let check_choices = choices.clone();
    let update_choices = choices.clone();
    let reference = format!("{REF_VOTE}{canonical_key}:{}", vote_choices_text(&choices));
    publish_post_with_impl(
        state,
        "",
        vec![reference],
        app,
        Some(gen),
        &[],
        Some(Box::new(move |d: &AppData| {
            now() <= end
                && effective_vote_op_scan(d, &check_key, &check_poll)
                    .is_none_or(|o| o.choices != check_choices)
        })),
        Some(Box::new(move |d: &mut AppData, post: &CachedPost| {
            merge_vote_op(
                &mut d.my_vote_ops,
                &mutation_key,
                &cached_key(post),
                &update_choices,
                post.created_at,
                post.device_sequence,
                &post.device_hex,
            );
        })),
        || {},
        None,
        None,
    )?;
    Ok(())
}

fn react_post_with(
    state: &AppState,
    key: String,
    action: String,
    app: Option<&tauri::AppHandle>,
) -> Result<(), String> {
    react_post_with_impl(state, key, action, app, || {})
}

/// 反応の操作を対象ごとの最終状態にマージする。スタンプ(時刻, 連番, 端末)の
/// 新しい操作だけが効く(古い操作・同じ操作の再マージでは false)。一覧はスタンプの
/// 新しい順に保ち、上限を超えたら古い操作から落とす。
pub(crate) fn merge_reaction_op(
    ops: &mut Vec<ReactionOp>,
    target: &str,
    on: bool,
    at: u64,
    seq: u64,
    dev: &str,
) -> bool {
    let id = identity_of_post_key(target);
    if let Some(o) = ops
        .iter_mut()
        .find(|o| identity_of_post_key(&o.target) == id)
    {
        if (o.at, o.seq, o.dev.as_str()) >= (at, seq, dev) {
            return false;
        }
        o.on = on;
        o.at = at;
        o.seq = seq;
        o.dev = dev.to_string();
    } else {
        ops.push(ReactionOp {
            target: target.to_string(),
            on,
            at,
            seq,
            dev: dev.to_string(),
        });
    }
    // スタンプの新しい順に並べ直して上限をかける(操作は稀なので毎回ソートでよい)。
    ops.sort_by(|x, y| (y.at, y.seq, y.dev.as_str()).cmp(&(x.at, x.seq, x.dev.as_str())));
    ops.truncate(MAX_REACTIONS);
    true
}

/// 投票の操作を記録にマージする。同じ対象でも投票投稿ごとに残し、
/// 最後の操作が削除・無効なら 1 つ前に戻れるようにする。
pub(crate) fn merge_vote_op(
    ops: &mut Vec<VoteOp>,
    target: &str,
    post_key: &str,
    choices: &[u32],
    at: u64,
    seq: u64,
    dev: &str,
) -> bool {
    if parse_post_key(target).is_none()
        || parse_post_key(post_key).is_none()
        || choices.is_empty()
        || choices.windows(2).any(|w| w[0] >= w[1])
    {
        return false;
    }
    let post_id_key = identity_of_post_key(post_key);
    if ops
        .iter()
        .any(|o| identity_of_post_key(&o.post_key) == post_id_key)
    {
        return false;
    }
    ops.push(VoteOp {
        target: target.to_string(),
        post_key: post_key.to_string(),
        choices: choices.to_vec(),
        at,
        seq,
        dev: dev.to_string(),
    });
    ops.sort_by(|x, y| (y.at, y.seq, y.dev.as_str()).cmp(&(x.at, x.seq, x.dev.as_str())));
    let mut per_target: HashMap<String, usize> = HashMap::new();
    ops.retain(|o| {
        let n = per_target
            .entry(identity_of_post_key(&o.target))
            .or_insert(0);
        *n += 1;
        *n <= MAX_VOTE_OPS_PER_TARGET
    });
    ops.truncate(MAX_REACTIONS);
    // 実際に残ったかで返す — 対象の枠で即座に追い出される古い操作の
    // マージでは変更なしとし、新着がなくても Vault の書き込みが
    // 毎回走らないようにする。
    ops.iter()
        .any(|o| identity_of_post_key(&o.post_key) == post_id_key)
}

/// 今の反応の状態(ついていれば true)。操作の記録がなければ false。
pub(crate) fn reaction_on(d: &AppData, target: &str, is_like: bool) -> bool {
    let ops = if is_like {
        &d.my_like_ops
    } else {
        &d.my_repost_ops
    };
    let id = identity_of_post_key(target);
    ops.iter()
        .find(|o| identity_of_post_key(&o.target) == id)
        .is_some_and(|o| o.on)
}

pub(crate) fn vote_op_deleted(d: &AppData, post_key: &str) -> bool {
    let id = identity_of_post_key(post_key);
    if d
        .deleted_posts
        .iter()
        .any(|k| identity_of_post_key(k) == id)
    {
        return true;
    }
    // 通知で確かめた削除の記録も見る(集計と同じ。見ないと表示では
    // 未投票なのに「同じ選択肢で投票済み」と判定する不整合が起きうる)。
    if is_inbound_deleted(d, &id) {
        return true;
    }
    let Some(k) = parse_post_key(post_key) else {
        return true;
    };
    let author = hex_encode(&k.author);
    d.timeline.iter().chain(d.inbound.iter()).any(|p| {
        p.author_hex == author
            && p.refs.iter().any(|r| {
                r.strip_prefix(REF_DELETE)
                    .is_some_and(|t| identity_of_post_key(t) == id)
            })
    })
}

/// 操作が有効か(削除されていない・期限内・選択が正しい)。削除の判定は
/// 集計済みの削除集合で行う(操作や連鎖を毎回なめ直さない)。
fn vote_op_usable(op: &VoteOp, poll: &kamelio_core::objects::Poll, deleted: &HashSet<String>) -> bool {
    !deleted.contains(&identity_of_post_key(&op.post_key))
        && op.at <= poll.end
        && vote_choices_valid(poll, &op.choices)
}

/// 削除済みになった投票操作を ops から除く。削除済みのまま残すと対象ごとの
/// 枠(4 件)を食い潰して、古い票の取消しや他端末の票の収束ができなくなる。
pub(crate) fn purge_deleted_vote_ops(d: &mut AppData) -> bool {
    let dead: Vec<String> = d
        .my_vote_ops
        .iter()
        .filter(|o| vote_op_deleted(d, &o.post_key))
        .map(|o| identity_of_post_key(&o.post_key))
        .collect();
    if dead.is_empty() {
        return false;
    }
    d.my_vote_ops
        .retain(|o| !dead.iter().any(|k| *k == identity_of_post_key(&o.post_key)));
    true
}

fn effective_vote_op<'a>(
    d: &'a AppData,
    agg: &Agg,
    target: &str,
    poll: &kamelio_core::objects::Poll,
) -> Option<&'a VoteOp> {
    // 削除は取消しで、1 つ前の投票に戻る。操作は対象ごとにスタンプの新しい順。
    let idx = agg.my_votes.get(&identity_of_post_key(target))?;
    idx.iter()
        .map(|i| &d.my_vote_ops[*i])
        .find(|op| vote_op_usable(op, poll, &agg.deleted))
}

/// 集計の外(投票のクリック時など)で、いま有効な自分の投票操作を返す。
/// 操作を全部なめるが利用者の操作ごとに 1 回なので十分速い。
fn effective_vote_op_scan<'a>(
    d: &'a AppData,
    target: &str,
    poll: &kamelio_core::objects::Poll,
) -> Option<&'a VoteOp> {
    let id = identity_of_post_key(target);
    let mut mine: Vec<&VoteOp> = d
        .my_vote_ops
        .iter()
        .filter(|o| identity_of_post_key(&o.target) == id)
        .collect();
    mine.sort_by(|x, y| (y.at, y.seq, y.dev.as_str()).cmp(&(x.at, x.seq, x.dev.as_str())));
    mine.into_iter().find(|op| {
        !vote_op_deleted(d, &op.post_key)
            && op.at <= poll.end
            && vote_choices_valid(poll, &op.choices)
    })
}

/// 同期で届いた自分の投稿(リンク済みの他端末の分を含む)から反応の操作をマージする。
/// これで端末をまたいだいいね・リポストの状態が収束する(同じ投稿に別端末から
/// 重ねていいねできてしまう問題の修正)。自分の投稿は端末リストで署名を確かめたものだけが
/// キャッシュに入るので、ここでは内容をそのまま信用してよい。
pub(crate) fn merge_own_reaction_ops(d: &mut AppData, self_hex: &str) -> bool {
    // いったん集めてからマージする(timeline を読みながら ops を変更できない)。
    let mut found: Vec<(bool, String, bool, u64, u64, String)> = Vec::new();
    let mut found_votes: Vec<(String, String, Vec<u32>, u64, u64, String)> = Vec::new();
    // 削除済みの投稿の操作はマージしない(取消した投票が同期で復活しないように)。
    // 判定は 1 度だけ集める。
    let mut deleted_ids: HashSet<String> = d
        .deleted_posts
        .iter()
        .map(|k| identity_of_post_key(k))
        .collect();
    deleted_ids.extend(d.inbound_deleted.iter().cloned());
    deleted_ids.extend(d.inbound_deleted_speculative.iter().cloned());
    for x in d.timeline.iter().chain(d.inbound.iter()) {
        for t in x.refs.iter().filter_map(|r| r.strip_prefix(REF_DELETE)) {
            if t.split('.').next() == Some(x.author_hex.as_str()) {
                deleted_ids.insert(identity_of_post_key(t));
            }
        }
    }
    for p in d.timeline.iter().chain(d.inbound.iter()) {
        if p.author_hex != self_hex {
            continue;
        }
        if deleted_ids.contains(&cached_identity(p)) {
            continue;
        }
        for r in &p.refs {
            let parsed = [
                (REF_LIKE, true, true),
                (REF_UNLIKE, true, false),
                (REF_REPOST, false, true),
                (REF_UNREPOST, false, false),
            ]
            .iter()
            .find_map(|(pre, is_like, on)| r.strip_prefix(pre).map(|t| (*is_like, t, *on)));
            if let Some((is_like, target, on)) = parsed {
                // 本文・添付のある rp:/ur: は引用リポスト — リポスト操作として拾わない。
                // ここを通さないと、自分が書いた引用が端末間同期で届いたときに
                // 「リポストした」操作として記録され、集計(my_repost_on 経由)と
                // リポストボタンの状態が誤る(集計側と同じ判定)。
                let quote = !is_like
                    && (!p.body.trim().is_empty() || !atts_of(&p.refs).is_empty());
                if !quote {
                    found.push((
                        is_like,
                        target.to_string(),
                        on,
                        p.created_at,
                        p.device_sequence,
                        p.device_hex.clone(),
                    ));
                    continue;
                }
            }
            if let Some(rest) = r.strip_prefix(REF_VOTE) {
                // vote_target_of と同じ規則: 本文なし・参照が vt: 1 件だけの投稿。
                if p.body.is_empty() && p.refs.len() == 1 {
                    if let Some((target, text)) = split_vote_ref(rest) {
                        if let Some(choices) = parse_vote_choices(text) {
                            found_votes.push((
                                target.to_string(),
                                cached_key(p),
                                choices,
                                p.created_at,
                                p.device_sequence,
                                p.device_hex.clone(),
                            ));
                        }
                    }
                }
            }
        }
    }
    let mut changed = false;
    for (is_like, target, on, at, seq, dev) in found {
        let ops = if is_like {
            &mut d.my_like_ops
        } else {
            &mut d.my_repost_ops
        };
        changed |= merge_reaction_op(ops, &target, on, at, seq, &dev);
    }
    for (target, post_key, choices, at, seq, dev) in found_votes {
        changed |= merge_vote_op(
            &mut d.my_vote_ops,
            &target,
            &post_key,
            &choices,
            at,
            seq,
            &dev,
        );
    }
    changed
}

pub(crate) fn react_post_with_impl(
    state: &AppState,
    key: String,
    action: String,
    app: Option<&tauri::AppHandle>,
    before_publish: impl FnOnce(),
) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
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
    // no-op 判定は publish の critical section 内の再検査だけを権威にする。
    // ここで事前判定して早期 return すると、直前の操作(取り消しなど)の確定を待たずに
    // 並んで飛んできた後の操作が古い状態を読んで黙って捨てられる(連打で
    // 付け直しが消える問題)。世代の検査は publish 側でも行われる。
    before_publish();
    // ローカルの反応状態は publish の critical section 内で更新し、投稿連鎖の確定と
    // 1 つの Vault 永続化トランザクションにする。no-op 判定も同じ critical section で
    // 再検査する(事前判定だけでは、並んだ 2 件の反応が両方 mutation に進みうる)。
    // publish が確定前に失敗した場合は mutation 自体が実行されず、配布だけの失敗では
    // ロールバックしない(投稿と状態を矛盾させない)。
    let mutation_key = key.clone();
    let check_key = key.clone();
    publish_post_with_impl(
        state,
        "",
        vec![format!("{prefix}{key}")],
        app,
        Some(gen),
        &[],
        Some(Box::new(move |d: &AppData| {
            reaction_on(d, &check_key, is_like) != add
        })),
        Some(Box::new(move |d: &mut AppData, post: &CachedPost| {
            let ops = if is_like {
                &mut d.my_like_ops
            } else {
                &mut d.my_repost_ops
            };
            merge_reaction_op(
                ops,
                &mutation_key,
                add,
                post.created_at,
                post.device_sequence,
                &post.device_hex,
            );
        })),
        || {},
        None,
        None,
    )?;
    Ok(())
}

/// ブックマークの切り替え(手元だけ。相手にもノードにも知られない)。戻り値は新しい状態。
#[tauri::command(async)]
pub fn toggle_bookmark(key: String, state: tauri::State<AppState>) -> Result<bool, String> {
    toggle_bookmark_core(&state, key)
}

pub(crate) fn toggle_bookmark_core(state: &AppState, key: String) -> Result<bool, String> {
    let key = key.trim().to_ascii_lowercase();
    parse_post_key(&key).ok_or("bad post key")?;
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(state, gen, |d| {
        // 表記の揃っていないキー(連番位置の違い)でも同じ投稿として扱う。
        // 厳密一致だとエイリアス表記で付けた印を正規表記から外せなくなる。
        let id = identity_of_post_key(&key);
        let on = if d.bookmarks.iter().any(|b| identity_of_post_key(&b.key) == id) {
            d.bookmarks.retain(|b| identity_of_post_key(&b.key) != id);
            false
        } else {
            let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
            let p = find_cached(d, &foreign, &key).ok_or("post not found")?;
            drop(foreign);
            d.bookmarks.insert(
                0,
                Bookmark {
                    key: key.clone(),
                    author_hex: p.author_hex.clone(),
                    body: p.body.clone(),
                    at: p.at,
                    atts: atts_of(&p.refs),
                    created_at: p.created_at,
                    device_sequence: p.device_sequence,
                    poll: p.poll.clone(),
                    poll_known: p.poll_known,
                },
            );
            d.bookmarks.truncate(MAX_BOOKMARKS);
            true
        };
        Ok((on, true))
    })
}

#[tauri::command(async)]
pub fn list_bookmarks(state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    list_bookmarks_core(&state)
}

pub(crate) fn list_bookmarks_core(state: &AppState) -> Result<Vec<PostInfo>, String> {
    let self_hex = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    Ok(d.bookmarks
        .iter()
        .filter_map(|b| find_cached(&d, &foreign, &b.key))
        .filter(|p| displayable(p, &agg))
        .filter_map(|p| crate::engine::moderation::visible_post_info(&d, &p, &self_hex, &agg))
        .collect())
}

// ---------------------------------------------------------------------------
// 個別の投稿・スレッド・ユーザーページ(ネットワークから直接取る)
// ---------------------------------------------------------------------------

/// 端末リスト(ルート鍵で検証済み、短期キャッシュつき)を得る。
/// `require_device` がキャッシュに無ければネットワークから取り直す。
fn device_vk_for(
    state: &AppState,
    conns: &mut NodeConns,
    account: &AccountId,
    require_device: Option<&[u8; 16]>,
) -> Option<kamelio_core::objects::DeviceList> {
    if missing_device_list_cached(state, account) {
        return None;
    }
    for i in 0..conns.addrs.len() {
        let Some(conn) = conns.get(i) else { continue };
        if let Ok(Some((l, _root))) = cached_device_list(state, conn, account, require_device) {
            return Some(l);
        }
    }
    // 有効なキャッシュに指定の端末が無いだけで失敗したなら、アカウント自体は
    // 存在するので「欠落」として覚えない。
    let has_fresh_cached = state
        .device_list_cache
        .lock()
        .ok()
        .and_then(|c| {
            c.get(account)
                .map(|(at, _)| now().saturating_sub(*at) < DEVICE_LIST_CACHE_TTL_SECS)
        })
        .unwrap_or(false);
    // 接続すらできなかったときは「アカウントが無い」と覚えない(負のキャッシュで
    // 通信復帰後の検証まで 45 秒止めてしまうのを防ぐ)。
    if !has_fresh_cached && !conns.all_dead() {
        note_missing_device_list(state, account);
    }
    None
}

/// 端末リスト(ルート鍵で検証済み)を得る。
fn device_vk(
    state: &AppState,
    conns: &mut NodeConns,
    account: &AccountId,
) -> Option<kamelio_core::objects::DeviceList> {
    device_vk_for(state, conns, account, None)
}

fn to_cached(key_seq: u64, p: &PublicPost) -> CachedPost {
    CachedPost {
        id: hex_encode(&p.post_id),
        author_hex: hex_encode(&p.author_id),
        device_hex: hex_encode(&p.device_id),
        body: p.content.chars().take(MAX_POST_BYTES).collect(),
        at: p.created_at.min(now().saturating_add(MAX_CLOCK_SKEW_SECS)),
        created_at: p.created_at,
        key_seq,
        device_sequence: p.device_sequence,
        refs: sanitize_refs(&p.attachment_refs),
        cw: sanitize_cw(p.cw.as_deref()),
        poll: p.poll.clone(),
        poll_known: true,
    }
}

fn fetch_single_post_with_conns(
    state: &AppState,
    conns: &mut NodeConns,
    k: &PostKey,
) -> Option<CachedPost> {
    let list = device_vk_for(state, conns, &k.author, Some(&k.device))?;
    if now() >= list.expires_at {
        return None;
    }
    let (vk_bytes, max_seq) = if let Some(entry) = list.devices.iter().find(|d| d.device_id == k.device) {
        (&entry.verify_key, None)
    } else {
        let r = list.retired_devices.iter().find(|r| r.device_id == k.device)?;
        (&r.verify_key, Some(r.max_sequence_exclusive))
    };
    let vk = HybridVerifyingKey::from_bytes(vk_bytes).ok()?;
    let (author, device, post_id) = (k.author, k.device, k.post_id);
    let check = |b: &[u8]| -> Option<SignedObject<PublicPost>> {
        let obj = SignedObject::<PublicPost>::decode_envelope(b).ok()?;
        obj.verify(&vk).ok()?;
        (obj.payload.author_id == author
            && obj.payload.device_id == device
            && obj.payload.post_id == post_id
            && max_seq.is_none_or(|m| obj.payload.device_sequence < m))
            .then_some(obj)
    };
    // 表記どおりの位置を先に試し、無ければ前後の位置も試す。同じ投稿は
    // アプリ(device_sequence + 1)と CLI(device_sequence)のどちらの位置にも
    // 置かれうる(ミラーも同様)ため、表記の位置の写しが期限切れ・上書きで
    // 無くなっていても、もう一方に生きた写しがあれば検証できる。
    // 中身の検査(post_id・端末・署名)は同じなので、別物を取り違えることはない。
    let mut positions = vec![k.key_seq];
    if k.key_seq > 0 {
        positions.push(k.key_seq - 1);
    }
    // key_seq は未信頼の入力で u64::MAX も通る。checked_add でないと debug で
    // panic・release で 0 にラップして無関係の投稿を引いてしまう。
    if let Some(next) = k.key_seq.checked_add(1) {
        positions.push(next);
    }
    // 署名の無い削除の印(DELETED_MARKER)は post_id を持たない固定バイト列で、
    // 隣接する位置は別の投稿の正規スロットになりうる。印で署名検証済みの投稿を
    // 覆すことはできない(悪意あるノード 1 台が印を返すだけの検閲になる)。
    // 削除の正本は署名付き dl: であり、クライアント側の削除の記録が見せない
    // 判断を担う。検証に通る写しが見つかったらその時点で返す。
    for seq in positions {
        let key = kamelio_client::social::post_key(&k.author, &k.device, seq);
        if let Ok(Some(obj)) = conns.fetch_post(&key, &check) {
            if key_matches(seq, &obj.payload) {
                return Some(to_cached(seq, &obj.payload));
            }
        }
    }
    None
}

/// 1 件の投稿をノードから取って検証する(署名・著者・端末・キー・投稿 ID)。
pub(crate) fn fetch_single_post(
    state: &AppState,
    nodes: &[String],
    k: &PostKey,
    route: NetRoute,
) -> Option<CachedPost> {
    let mut conns = NodeConns::new(state, nodes, route);
    fetch_single_post_with_conns(state, &mut conns, k)
}

fn update_bookmark_from_post(state: &AppState, scope: &ViewerScope, p: &CachedPost) {
    let key = cached_key(p);
    // 世代の再確認と書き込み・永続化を同じ persist_lock critical section で行う。
    // アカウント切り替えと競合すると、切り替え前のアカウントの取得結果を新しい
    // アカウントのブックマークに書き込んだり、メモリだけの更新が永続化に
    // 漏れたりする。
    let Ok(_persist) = state.persist_lock.lock() else {
        return;
    };
    if !scope.is_current(state) {
        return;
    }
    let id = identity_of_post_key(&key);
    let changed = with_app_data(state, |d| {
        let mut changed = false;
        // ブックマークの照合も同一性で(連番の違う表記で保存されていても更新する)。
        if let Some(b) = d
            .bookmarks
            .iter_mut()
            .find(|b| identity_of_post_key(&b.key) == id)
        {
            let fresh = b.poll_known
                && b.body == p.body
                && b.at == p.at
                && b.created_at == p.created_at
                && b.device_sequence == p.device_sequence
                && b.poll == p.poll;
            if !fresh {
                b.body = p.body.clone();
                b.at = p.at;
                b.atts = atts_of(&p.refs);
                b.created_at = p.created_at;
                b.device_sequence = p.device_sequence;
                b.poll = p.poll.clone();
                b.poll_known = true;
                changed = true;
            }
        }
        // タイムラインと通知のキャッシュにも確定した poll を反映する。旧版の
        // 保存分(poll 不明)のままだと、表示された poll への投票が「対象不明」の
        // まま通らず、対象確認のたびに取り直しが繰り返される。
        for q in d.timeline.iter_mut().chain(d.inbound.iter_mut()) {
            if cached_identity(q) == id && (!q.poll_known || q.poll != p.poll) {
                q.poll = p.poll.clone();
                q.poll_known = true;
                changed = true;
            }
        }
        changed
    })
    .unwrap_or(false);
    if changed {
        let _ = crate::persist_vault_locked(state);
    }
}

/// 投稿を 1 件得る(手元 → ネットワーク)。
#[tauri::command(async)]
pub fn get_post(key: String, state: tauri::State<AppState>) -> Result<Option<PostInfo>, String> {
    get_post_core(&state, key)
}

pub(crate) fn get_post_core(state: &AppState, key: String) -> Result<Option<PostInfo>, String> {
    let scope = ViewerScope::capture(state)?;
    let self_hex = scope.viewer_hex.clone();
    let key = key.trim().to_ascii_lowercase();
    let k = parse_post_key(&key).ok_or("bad post key")?;
    let (local, incomplete) = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        if d.blocked.contains(&hex_encode(&k.author)) {
            return Ok(None);
        }
        let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
        find_cached_full(&d, &foreign, &key)
            .map(|(p, incomplete)| (Some(p), incomplete))
            .unwrap_or((None, false))
    };
    let p = match local {
        Some(p) if !incomplete => p,
        _ => {
            let own = own_node_addrs(state);
            let nodes = state
                .app_data
                .lock()
                .map_err(|_| "lock poisoned")
                .map(|d| search_nodes(&d, &own))?;
            match fetch_single_post(state, &nodes, &k, scope.route) {
                Some(p) => {
                    let delete_targets = author_valid_delete_targets(&p);
                    record_deletions_for_viewer(state, &scope, &delete_targets)?;
                    remember_foreign_for_viewer(state, &scope, std::slice::from_ref(&p))?;
                    update_bookmark_from_post(state, &scope, &p);
                    p
                }
                // 取りに行って初めて無いと分かる。ネットワークに届かないだけなら、
                // 表示だけはブックマークの写しに戻す(poll 不明のまま確定扱いしないのは
                // 投票側で別途防ぐ)。
                None => match local {
                    Some(p) => p,
                    None => return Ok(None),
                },
            }
        }
    };
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    // 著者が削除した投稿は出さない(手元に写しが残っていても)。
    if agg.deleted.contains(&cached_identity(&p)) {
        return Ok(None);
    }
    Ok(crate::engine::moderation::visible_post_info(
        &d, &p, &self_hex, &agg,
    ))
}

/// 投稿への返信(手元に届いているもの = フォロー中のアカウントと自分の返信、それに
/// 「みんなの投稿」に載っている返信)。
///
/// フォローしていない相手の返信は中央の索引が無いので、ノードの「みんなの投稿」の
/// 新しい分から探す(相手が掲載を選んだ返信だけが見つかる)。
/// 「みんなの投稿」の先頭ページを最後に取得した時刻(get_replies の連続取得を間引く)。
static LAST_PUBLIC_SYNC: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const REPLIES_PUBLIC_SYNC_SECS: u64 = 30;

#[tauri::command(async)]
pub fn get_replies(
    key: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<Vec<PostInfo>, String> {
    let key = key.trim().to_ascii_lowercase();
    parse_post_key(&key).ok_or("bad post key")?;
    let gen = current_session_gen(&state);
    // 失敗(ノードにつながらない・古いノード)しても手元の分は返す。
    // 直近で「みんなの投稿」を取得済みなら重複した大量 RPC を避ける。
    let last_pub = LAST_PUBLIC_SYNC.load(std::sync::atomic::Ordering::Relaxed);
    if cfg!(test) || now().saturating_sub(last_pub) >= REPLIES_PUBLIC_SYNC_SECS {
        let _ = public_timeline_core(&state, None);
    }
    // 最新ページの取得で反応通知が増えたらフロントへ即座に知らせる。
    emit_notif_change(&app, &state, gen);
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, &self_hex);
    let reply_target = identity_of_post_key(&key);
    let mut seen = HashSet::new();
    let mut out: Vec<PostInfo> = d
        .timeline
        .iter()
        .chain(d.inbound.iter())
        .chain(foreign.iter())
        .filter(|p| !d.blocked.contains(&p.author_hex))
        .filter(|p| {
            ref_target(&p.refs, REF_REPLY).is_some_and(|t| identity_of_post_key(t) == reply_target)
        })
        .filter(|p| displayable(p, &agg) && !extras::is_muted(&d, p, &self_hex))
        .filter(|p| seen.insert(cached_identity(p)))
        .filter_map(|p| crate::engine::moderation::visible_post_info(&d, p, &self_hex, &agg))
        .collect();
    // 投稿者自身の続き(スレッド)を先に、ほかは古い順。
    let author = key.split('.').next().unwrap_or("").to_string();
    out.sort_by_key(|p| (p.author != author, p.at));
    Ok(out)
}

#[derive(Serialize)]
pub struct FollowListEntry {
    pub account: String,
    pub name: String,
    pub avatar: String,
    pub following: bool,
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
    /// ヘッダー画像(添付参照)と固定投稿のキー(プロフィールの拡張。無ければ空)。
    pub header: String,
    pub pinned: String,
    /// 相手が自分をフォローしている(フォローの通知を確かめたもの)。
    pub follows_you: bool,
    pub muted: bool,
    /// 相手が公開設定オンで共有しているフォロー中一覧(`None` = 非公開)。
    pub public_following: Option<Vec<FollowListEntry>>,
    /// 相手が公開設定オンで共有しているフォロワー一覧(`None` = 非公開)。
    pub public_followers: Option<Vec<FollowListEntry>>,
    /// 相手がプロフィールで宣言している運営ノードアドレス一覧(空 = 未設定)。
    pub operator_nodes: Vec<String>,
    /// ノード側の `/kamelio-node.json` の `operator`・`advertise` と相互一致して稼働確認できたか。
    pub operator_verified: bool,
    /// 宣言ノードごとの確認状態(自分または確認済みの相手のみ表示に使う)。
    pub operator_statuses: Vec<crate::engine::OperatorNodeStatus>,
    /// 既に同期済みの共有ブロックリスト登録件数(未購読・未取得なら 0)。
    pub mod_list_count: usize,
    /// さらに古い投稿を読むときのカーソル(null なら続きなし)。
    pub next: Option<String>,
}

/// ユーザーページの投稿一覧の続き。
#[derive(Serialize)]
pub struct UserPostsPage {
    pub posts: Vec<PostInfo>,
    pub next: Option<String>,
}

/// ユーザーページの投稿ページング用カーソル。端末ごとに次に読むキー連番の上限(排他)を持つ。
fn user_posts_cursor_encode(next: &HashMap<[u8; 16], u64>) -> Option<String> {
    if next.is_empty() {
        return None;
    }
    let mut items: Vec<(&[u8; 16], u64)> = next.iter().map(|(k, v)| (k, *v)).collect();
    items.sort_by_key(|(k, _)| **k);
    Some(
        items
            .iter()
            .map(|(k, v)| format!("{}:{v}", hex_encode(*k)))
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn user_posts_cursor_parse(s: &str) -> Option<HashMap<[u8; 16], u64>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut out = HashMap::new();
    for part in s.split(',') {
        let (dev, bound) = part.split_once(':')?;
        if dev.len() != 32 {
            return None;
        }
        let bytes = hex_decode(dev)?;
        let id = <[u8; 16]>::try_from(bytes.as_slice()).ok()?;
        let bound: u64 = bound.parse().ok()?;
        if bound == 0 || out.insert(id, bound).is_some() {
            return None;
        }
    }
    Some(out)
}

/// ユーザーページ: プロフィールと最近の投稿をノードから直接取る(連絡先でなくてもよい)。
#[tauri::command(async)]
pub fn fetch_user(account: String, state: tauri::State<AppState>) -> Result<UserView, String> {
    fetch_user_core(&state, account)
}

/// ユーザーページの続きの投稿を取る。
#[tauri::command(async)]
pub fn fetch_user_posts(
    account: String,
    before: String,
    state: tauri::State<AppState>,
) -> Result<UserPostsPage, String> {
    fetch_user_posts_core(&state, account, before)
}

pub(crate) fn fetch_user_core(state: &AppState, account: String) -> Result<UserView, String> {
    let (hex, invite_nodes) = parse_invite(&account).ok_or("invalid account id")?;
    let acc = hex_to_account(&hex).ok_or("invalid account id")?;
    let scope = ViewerScope::capture(state)?;
    let self_hex = scope.viewer_hex.as_str();
    let own = own_node_addrs(state);
    let (mut nodes, route, mut hints) = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
        (
            search_nodes(&d, &own),
            scope.route,
            author_device_hints(&d, &foreign, &hex),
        )
    };
    if hex == self_hex {
        if let Ok((dev, seq)) = with_same_client(state, scope.gen, |c| {
            Ok((c.account().device().device_id(), c.feed_sequence().0))
        }) {
            let e = hints.entry(dev).or_insert(0);
            *e = (*e).max(seq.saturating_add(1));
        }
    }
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
    let mut ext: Option<kamelio_core::objects::ProfileExt> = None;
    let mut fetched: Vec<CachedPost> = Vec::new();
    let mut delete_refs: Vec<String> = Vec::new();
    let mut next_posts: Option<String> = None;
    if !nodes.is_empty() && !blocked {
        let mut conns = NodeConns::new(state, &nodes, route);
        // プロフィールと拡張(ルート鍵で検証)。答えたノード 3 つまでから、それぞれ版の新しい方を
        // 使う(更新がまだ届いていないノードが先頭にあると、古いヘッダー・固定投稿を出してしまう)。
        // ルート鍵は自己証明(アカウント ID = 鍵のハッシュ)なので、一度得たら使い回す。
        const PROFILE_SOURCES: usize = 3;
        let mut root: Option<HybridVerifyingKey> = None;
        let mut best: Option<kamelio_core::objects::Profile> = None;
        let mut answered = 0usize;
        for (i, addr) in nodes.iter().enumerate() {
            if answered >= PROFILE_SOURCES {
                break;
            }
            if answered >= 1 && is_onion_node_addr(addr) {
                break;
            }
            let Some(conn) = conns.get(i) else { continue };
            if root.is_none() {
                root = cached_root_key(state, conn, &acc).ok().flatten();
            }
            let Some(root) = root.as_ref() else { continue };
            found = true;
            let mut any = false;
            if let Ok(Some(e)) = Client::fetch_profile_ext(conn, &acc, root) {
                any = true;
                if ext.as_ref().is_none_or(|x| e.version > x.version) {
                    ext = Some(e);
                }
            }
            if let Ok(Some(p)) = Client::fetch_profile_full(conn, &acc, root) {
                any = true;
                if best.as_ref().is_none_or(|x| p.version > x.version) {
                    best = Some(p);
                }
            }
            if any {
                answered += 1;
            }
        }
        if let Some(p) = best {
            let (n, b, a): (String, String, String) = (
                p.display_name.chars().take(MAX_PROFILE_CHARS).collect(),
                p.bio.chars().take(MAX_PROFILE_CHARS).collect(),
                p.avatar_ref
                    .filter(|r| media::is_image_ref(r))
                    .unwrap_or_default(),
            );
            if !n.is_empty() {
                remember_display_for_viewer(state, &scope, &hex, &n, &a);
            }
            profile = Some((n, b, a));
        }
        if let Some(list) = device_vk(state, &mut conns, &acc).filter(|l| now() < l.expires_at) {
            found = true;
            let (batch, batch_deletes, batch_next) = fetch_user_posts_page(
                &mut conns,
                &acc,
                &hex,
                &list,
                &mut hints,
                None,
            );
            fetched = batch;
            delete_refs = batch_deletes;
            next_posts = batch_next;
        }
        // 公開フォロー一覧の相手のうち、まだ名前を分かっていない人のプロフィールを
        // まとめて取得する(取得しないと hex の短縮表示のままになる)。自分自身の
        // プロフィールで拡張を取得できない場合も、手元の一覧を同じように解決する。
        let lookup_ids: Vec<AccountId> = if let Some(e) = ext.as_ref() {
            e.following
                .iter()
                .flatten()
                .chain(e.followers.iter().flatten())
                .copied()
                .collect()
        } else if hex == self_hex {
            state
                .app_data
                .lock()
                .map(|d| {
                    let blocked: HashSet<&str> = d.blocked.iter().map(String::as_str).collect();
                    let mut ids = extras::collect_follow_ids(
                        self_hex,
                        d.contacts
                            .iter()
                            .filter(|c| c.follow && !blocked.contains(c.account_hex.as_str()))
                            .map(|c| c.account_hex.as_str()),
                    );
                    ids.extend(extras::collect_follow_ids(
                        self_hex,
                        d.followers
                            .iter()
                            .filter(|f| !blocked.contains(f.account_hex.as_str()))
                            .map(|f| f.account_hex.as_str()),
                    ));
                    ids
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if !lookup_ids.is_empty() {
            let (contacts_known, blocked_set) = state
                .app_data
                .lock()
                .map(|d| {
                    (
                        d.contacts
                            .iter()
                            .map(|c| c.account_hex.clone())
                            .collect::<HashSet<String>>(),
                        d.blocked.iter().cloned().collect::<HashSet<String>>(),
                    )
                })
                .unwrap_or_default();
            let mut targets: Vec<(String, AccountId)> = Vec::new();
            let mut looked: HashSet<String> = HashSet::new();
            for id in lookup_ids {
                if targets.len() >= MAX_NAME_LOOKUPS {
                    break;
                }
                let h = hex_encode(&id);
                if h == hex
                    || blocked_set.contains(&h)
                    || contacts_known.contains(&h)
                    || !looked.insert(h.clone())
                    || !extras::needs_name_lookup(self_hex, &h)
                {
                    continue;
                }
                targets.push((h, id));
            }
            if !targets.is_empty() {
                let accounts: Vec<AccountId> = targets.iter().map(|(_, a)| *a).collect();
                let roots = super::timeline::fetch_root_keys_batch(state, &mut conns, &accounts);
                let profile_keys: Vec<Vec<u8>> =
                    accounts.iter().map(|a| a.to_vec()).collect();
                let (profiles, profiles_incomplete) = conns.fetch_objects_verified(
                    kamelio_net::protocol::objkind::PROFILE,
                    &profile_keys,
                    &|key, bytes| {
                        let account = <[u8; 32]>::try_from(key).ok()?;
                        let root_vk = roots.get(&account)?;
                        let signed: SignedObject<kamelio_core::objects::Profile> =
                            SignedObject::decode_envelope(bytes).ok()?;
                        signed.verify(root_vk).ok()?;
                        if signed.payload.account != account {
                            return None;
                        }
                        Some(signed.payload)
                    },
                );
                for (h, account) in targets {
                    match profiles.get(account.as_slice()) {
                        Some(p) => {
                            let name: String =
                                p.display_name.chars().take(MAX_PROFILE_CHARS).collect();
                            let avatar = p
                                .avatar_ref
                                .clone()
                                .filter(|r| media::is_image_ref(r))
                                .unwrap_or_default();
                            remember_display_for_viewer(state, &scope, &h, &name, &avatar);
                        }
                        // 通信の一時障害・予算省略・ルート鍵未取得では空名を負キャッシュしない。
                        None if !profiles_incomplete && roots.contains_key(&account) => {
                            remember_display_for_viewer(state, &scope, &h, "", "");
                        }
                        None => {}
                    }
                }
            }
        }
    }
    let delete_targets: Vec<String> = delete_refs
        .iter()
        .map(|t| identity_of_post_key(t))
        .collect();
    if hex == self_hex {
        if !delete_refs.is_empty() {
            let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
            if !scope.is_current(state) {
                return Err(ACCOUNT_SWITCHED.into());
            }
            let changed = with_app_data(state, |d| {
                extras::record_own_delete_refs(d, self_hex, &delete_refs)
            })?;
            if changed {
                crate::persist_vault_locked(state)?;
            }
        }
    } else {
        record_deletions_for_viewer(state, &scope, &delete_targets)?;
    }
    remember_foreign_for_viewer(state, &scope, &fetched)?;
    if !scope.is_current(state) {
        return Err(ACCOUNT_SWITCHED.into());
    }
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let mut agg = aggregate(&d, self_hex);
    // 取ってきた中にある本人の削除の投稿も効かせる(フォローしていない相手の削除は手元の
    // 集計に入っていない。削除の印に置き換わっていないノードから元の投稿を得ることがある)。
    for t in &delete_targets {
        agg.deleted.insert(t.clone());
    }
    // 続きのページがあるときは手元のキャッシュを混ぜない。混ぜると古い投稿まで
    // 先に表示され、「もっと読み込む」で取る続きが全部表示済みの重複になって
    // 何も増えない(ネットワーク取得が空のときのフォールバックとしてだけ混ぜる)。
    let merge_local = next_posts.is_none();
    let mut seen = HashSet::new();
    let mut posts: Vec<PostInfo> = fetched
        .iter()
        .chain(
            d.timeline
                .iter()
                .filter(|p| merge_local && p.author_hex == hex),
        )
        .filter(|p| seen.insert((p.device_hex.clone(), p.id.clone())))
        .filter(|p| displayable(p, &agg))
        .filter_map(|p| crate::engine::moderation::visible_post_info(&d, p, self_hex, &agg))
        .collect();
    posts.sort_by_key(|p| std::cmp::Reverse(p.at));
    let (header, mut pinned) = match &ext {
        Some(e) => extras::sanitize_ext(&hex, &e.header_ref, &e.pinned),
        None if hex == self_hex => (d.profile_header.clone(), d.pinned_post.clone()),
        None => (String::new(), String::new()),
    };
    // 削除された投稿の固定は出さない。
    if agg.deleted.contains(&identity_of_post_key(&pinned)) {
        pinned.clear();
    }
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
    let blocked_display: HashSet<&str> = d.blocked.iter().map(String::as_str).collect();
    // ノードから拡張を取得できない自分のプロフィールでは、手元の一覧を表示する
    // (ヘッダー・固定投稿のフォールバックと同じ)。
    let local_follow_lists = (hex == self_hex).then(|| {
        let following = extras::collect_follow_ids(
            self_hex,
            d.contacts
                .iter()
                .filter(|c| c.follow && !blocked_display.contains(c.account_hex.as_str()))
                .map(|c| c.account_hex.as_str()),
        );
        let followers = extras::collect_follow_ids(
            self_hex,
            d.followers
                .iter()
                .filter(|f| !blocked_display.contains(f.account_hex.as_str()))
                .map(|f| f.account_hex.as_str()),
        );
        (following, followers)
    });
    let following_ids: Option<&[AccountId]> =
        match ext.as_ref().and_then(|e| e.following.as_deref()) {
            Some(ids) => Some(ids),
            None if ext.is_none() => local_follow_lists.as_ref().map(|(f, _)| f.as_slice()),
            None => None,
        };
    let follower_ids: Option<&[AccountId]> =
        match ext.as_ref().and_then(|e| e.followers.as_deref()) {
            Some(ids) => Some(ids),
            None if ext.is_none() => local_follow_lists.as_ref().map(|(_, f)| f.as_slice()),
            None => None,
        };
    let resolve_follow_list = |ids: Option<&[AccountId]>| -> Option<Vec<FollowListEntry>> {
        let ids = ids?;
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if !seen.insert(*id) {
                continue;
            }
            let h = hex_encode(id);
            if blocked_display.contains(h.as_str()) {
                continue;
            }
            let c = d.contacts.iter().find(|c| c.account_hex == h);
            let (entry_name, entry_avatar) = if h == self_hex {
                (d.profile_name.clone(), d.profile_avatar.clone())
            } else if let Some(c) = c {
                (c.display_name.clone(), c.avatar.clone())
            } else {
                let (cn, ca) = extras::cached_identity(self_hex, &h).unwrap_or_default();
                let n = if cn.is_empty() {
                    extras::account_known_name(&d, &h).unwrap_or_default()
                } else {
                    cn
                };
                (n, ca)
            };
            let entry_name = if entry_name.is_empty() {
                format!("{}…", &h[..8])
            } else {
                entry_name
            };
            out.push(FollowListEntry {
                account: h,
                name: entry_name,
                avatar: entry_avatar,
                following: c.is_some_and(|c| c.follow),
            });
        }
        Some(out)
    };
    let public_following = resolve_follow_list(following_ids);
    let public_followers = resolve_follow_list(follower_ids);
    let mut operator_nodes = ext
        .as_ref()
        .map(|e| sanitize_operator_nodes(&e.operator_nodes))
        .unwrap_or_default();
    if ext.is_none() && hex == self_hex {
        // ノードから拡張を取得できないときは手元の設定を表示する(ヘッダー・固定と同じ)。
        operator_nodes = sanitize_operator_nodes(&d.operator_nodes);
    }
    let mod_list_count = d
        .mod_list_states
        .iter()
        .find(|l| l.account_hex == hex)
        .map(|l| l.targets.len())
        .unwrap_or(0);
    // 相互検証: ノードの /kamelio-node.json にアクセスする間は app_data ロックを持たない。
    let view_is_self = hex == self_hex;
    let view_found = found || contact.is_some() || view_is_self;
    let view_is_contact = contact.is_some();
    let view_following = contact.is_some_and(|c| c.follow);
    let view_blocked = d.blocked.contains(&hex);
    let view_verified = contact.is_some_and(contact_verified);
    let view_follows_you = d.followers.iter().any(|f| f.account_hex == hex);
    let view_muted = d.muted_accounts.contains(&hex);
    drop(d);
    let operator_status =
        crate::engine::verify_declared_operator_nodes(state, &hex, &operator_nodes, scope.route);
    let operator_verified = operator_status.verified;
    let operator_statuses = operator_status.nodes;
    // ノードへの問い合わせ中にアカウントが切り替わっていたら、前の画面の結果を返さない。
    if !scope.is_current(state) {
        return Err(ACCOUNT_SWITCHED.into());
    }
    Ok(UserView {
        account: hex,
        found: view_found,
        name,
        bio,
        avatar,
        is_self: view_is_self,
        is_contact: view_is_contact,
        following: view_following,
        blocked: view_blocked,
        verified: view_verified,
        posts,
        header,
        pinned,
        follows_you: view_follows_you,
        muted: view_muted,
        public_following,
        public_followers,
        operator_nodes,
        operator_verified,
        operator_statuses,
        mod_list_count,
        next: next_posts,
    })
}

/// 1 端末の投稿を、キー連番の新しい側から最大 `USER_PAGE_POSTS` 件(反応だけを除く)読む。
/// `before_seq` があればそれより古いキーだけを対象にする。戻り値は続きを読む上限(排他)。
#[allow(clippy::too_many_arguments)]
fn fetch_user_device_posts(
    conns: &mut NodeConns,
    acc: &[u8; 32],
    hex: &str,
    device_id: [u8; 16],
    vk: &HybridVerifyingKey,
    max_seq: Option<u64>,
    before_seq: Option<u64>,
    hint: Option<u64>,
    fetched: &mut Vec<CachedPost>,
    delete_refs: &mut Vec<String>,
    delete_refs_seen: &mut HashSet<String>,
) -> Option<u64> {
    let prefix = [&acc[..], &device_id[..]].concat();
    let from = match before_seq {
        Some(b) => b.saturating_sub((USER_PAGE_FETCH_KEYS as u64) * 2),
        None => hint
            .filter(|h| *h > 0)
            .map(|h| h.saturating_sub(USER_PAGE_FETCH_KEYS as u64))
            .unwrap_or(0),
    };
    let mut seqs = conns.list_seqs(&prefix, from, MAX_LIST_PAGES)?;
    if let Some(b) = before_seq {
        seqs.retain(|&s| s < b);
    }
    seqs.sort_unstable();
    seqs.dedup();
    if seqs.is_empty() {
        return if from == 0 { None } else { Some(from) };
    }
    let keys: Vec<Vec<u8>> = seqs
        .iter()
        .rev()
        .take(USER_PAGE_FETCH_KEYS)
        .map(|&k| kamelio_client::social::post_key(acc, &device_id, k))
        .collect();
    let check = |key: &[u8], bytes: &[u8]| -> Option<CachedPost> {
        if key.len() != 56 {
            return None;
        }
        let mut k_author = [0u8; 32];
        k_author.copy_from_slice(&key[..32]);
        let mut k_device = [0u8; 16];
        k_device.copy_from_slice(&key[32..48]);
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&key[48..56]);
        let seq = u64::from_be_bytes(seq_bytes);
        if k_author != *acc || k_device != device_id {
            return None;
        }
        let obj = SignedObject::<PublicPost>::decode_envelope(bytes).ok()?;
        obj.verify(vk).ok()?;
        let p = &obj.payload;
        (p.author_id == *acc
            && p.device_id == device_id
            && max_seq.is_none_or(|m| p.device_sequence < m)
            && key_matches(seq, p))
            .then(|| to_cached(seq, p))
    };
    let mut got = 0usize;
    let mut next_bound: Option<u64> = None;
    let mut stopped = false;
    for (chunk_idx, chunk) in keys.chunks(USER_PAGE_FETCH_CHUNK).enumerate() {
        if got >= USER_PAGE_POSTS {
            break;
        }
        let (found, incomplete) = conns.fetch_objects_verified(
            kamelio_net::protocol::objkind::POST,
            chunk,
            &check,
        );
        for key in chunk {
            let Some(p) = found.get(key) else { continue };
            // 反応だけの投稿(削除の dl: を含む)は一覧に出さないが、
            // 著者の削除参照は集計に効かせる。
            for t in p.refs.iter().filter_map(|r| r.strip_prefix(REF_DELETE)) {
                if t.split('.').next() == Some(hex)
                    && delete_refs_seen.insert(t.to_string())
                {
                    delete_refs.push(t.to_string());
                }
            }
            if !is_reaction_only(p) && got < USER_PAGE_POSTS {
                fetched.push(p.clone());
                got += 1;
            }
            if got >= USER_PAGE_POSTS {
                let seq = super::key_seq(key).unwrap_or(0);
                let all_scanned = from == 0
                    && seqs.len() <= USER_PAGE_FETCH_KEYS
                    && seqs.first() == Some(&seq);
                next_bound = (seq > 0 && !all_scanned).then_some(seq);
                stopped = true;
                break;
            }
        }
        if stopped {
            break;
        }
        // 応答が途中で切れた・予算で省略された疑いがあるときは、これ以上
        // 古いキーへ進まず、取れた分だけを表示する(通信の増幅を抑える)。
        let last_seq = chunk.last().and_then(|k| super::key_seq(k)).unwrap_or(0);
        if (incomplete && found.len() < chunk.len())
            || (chunk_idx >= 1 && conns.legacy.iter().any(|x| *x))
        {
            next_bound = (last_seq > 0).then_some(last_seq);
            stopped = true;
            break;
        }
    }
    if !stopped {
        if from == 0 && seqs.len() <= USER_PAGE_FETCH_KEYS {
            next_bound = None;
        } else {
            let lowest = keys
                .last()
                .and_then(|k| super::key_seq(k))
                .unwrap_or(from);
            next_bound = (lowest > 0).then_some(lowest);
        }
    }
    next_bound
}

/// ユーザーページの 1 ページ分(端末をまたいで新しい順の候補)を取る。
fn fetch_user_posts_page(
    conns: &mut NodeConns,
    acc: &[u8; 32],
    hex: &str,
    list: &kamelio_core::objects::DeviceList,
    hints: &mut HashMap<[u8; 16], u64>,
    before: Option<&HashMap<[u8; 16], u64>>,
) -> (Vec<CachedPost>, Vec<String>, Option<String>) {
    let mut fetched = Vec::new();
    let mut delete_refs = Vec::new();
    let mut delete_refs_seen = HashSet::new();
    let mut next: HashMap<[u8; 16], u64> = HashMap::new();
    let mut targets: Vec<([u8; 16], &[u8], Option<u64>)> = list
        .devices
        .iter()
        .take(MAX_DEVICES_PER_AUTHOR)
        .map(|d| (d.device_id, d.verify_key.as_slice(), None))
        .collect();
    for r in list
        .retired_devices
        .iter()
        .take(kamelio_core::objects::MAX_RETIRED_DEVICES)
    {
        if r.max_sequence_exclusive > 0
            && !targets.iter().any(|(id, _, _)| *id == r.device_id)
        {
            targets.push((
                r.device_id,
                r.verify_key.as_slice(),
                Some(r.max_sequence_exclusive),
            ));
        }
    }
    for (device_id, vk_bytes, max_seq) in targets {
        let Ok(vk) = HybridVerifyingKey::from_bytes(vk_bytes) else {
            continue;
        };
        let (before_seq, hint) = match before {
            Some(map) => {
                let Some(&bound) = map.get(&device_id) else {
                    continue;
                };
                (Some(bound), None)
            }
            None => {
                // 引退端末は解除前の許可連番が上限。現役端末は同期位置・キャッシュから
                // 最新キーの見込みを得て、そこから新しい側を取る(一覧は昇順なので、
                // 先頭から数ページだけでは古い投稿しか取れない)。
                if let Some(m) = max_seq {
                    let e = hints.entry(device_id).or_insert(0);
                    *e = (*e).max(m.saturating_add(1));
                }
                (None, hints.get(&device_id).copied())
            }
        };
        let next_bound = fetch_user_device_posts(
            conns,
            acc,
            hex,
            device_id,
            &vk,
            max_seq,
            before_seq,
            hint,
            &mut fetched,
            &mut delete_refs,
            &mut delete_refs_seen,
        );
        if let Some(bound) = next_bound {
            next.insert(device_id, bound);
        }
    }
    (fetched, delete_refs, user_posts_cursor_encode(&next))
}

pub(crate) fn fetch_user_posts_core(
    state: &AppState,
    account: String,
    before: String,
) -> Result<UserPostsPage, String> {
    let (hex, invite_nodes) = parse_invite(&account).ok_or("invalid account id")?;
    let acc = hex_to_account(&hex).ok_or("invalid account id")?;
    let cursor = user_posts_cursor_parse(&before).ok_or("bad cursor")?;
    let scope = ViewerScope::capture(state)?;
    let self_hex = scope.viewer_hex.as_str();
    let own = own_node_addrs(state);
    let (mut nodes, route) = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        (search_nodes(&d, &own), scope.route)
    };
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
    if blocked || nodes.is_empty() {
        return Ok(UserPostsPage {
            posts: Vec::new(),
            next: None,
        });
    }
    let mut conns = NodeConns::new(state, &nodes, route);
    let Some(list) = device_vk(state, &mut conns, &acc).filter(|l| now() < l.expires_at) else {
        return Err("ノードに接続できませんでした".into());
    };
    let mut hints = HashMap::new();
    let (fetched, delete_refs, next) = fetch_user_posts_page(
        &mut conns,
        &acc,
        &hex,
        &list,
        &mut hints,
        Some(&cursor),
    );
    let delete_targets: Vec<String> = delete_refs
        .iter()
        .map(|t| identity_of_post_key(t))
        .collect();
    if hex == self_hex {
        if !delete_refs.is_empty() {
            let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
            if !scope.is_current(state) {
                return Err(ACCOUNT_SWITCHED.into());
            }
            let changed = with_app_data(state, |d| {
                extras::record_own_delete_refs(d, self_hex, &delete_refs)
            })?;
            if changed {
                crate::persist_vault_locked(state)?;
            }
        }
    } else {
        record_deletions_for_viewer(state, &scope, &delete_targets)?;
    }
    remember_foreign_for_viewer(state, &scope, &fetched)?;
    if !scope.is_current(state) {
        return Err(ACCOUNT_SWITCHED.into());
    }
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let mut agg = aggregate(&d, self_hex);
    for t in &delete_targets {
        agg.deleted.insert(t.clone());
    }
    let mut seen = HashSet::new();
    let mut posts: Vec<PostInfo> = fetched
        .iter()
        .filter(|p| seen.insert((p.device_hex.clone(), p.id.clone())))
        .filter(|p| displayable(p, &agg))
        .filter_map(|p| crate::engine::moderation::visible_post_info(&d, p, self_hex, &agg))
        .collect();
    posts.sort_by_key(|p| std::cmp::Reverse(p.at));
    drop(d);
    if !scope.is_current(state) {
        return Err(ACCOUNT_SWITCHED.into());
    }
    Ok(UserPostsPage { posts, next })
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
pub(crate) fn follow_and_notify(
    app: &tauri::AppHandle,
    state: &AppState,
    account: &str,
) -> Result<(), String> {
    let hex = parse_invite(account)
        .map(|(h, _)| h)
        .ok_or("invalid account id")?;
    let was_following = state
        .app_data
        .lock()
        .map(|d| d.contacts.iter().any(|c| c.account_hex == hex && c.follow))
        .unwrap_or(true);
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    add_contact_core(state, account)?;
    // 仮の印("dm:unknown:...")で届いていた DM 通知が連絡先に統合されたら即座に知らせる。
    emit_notif_change(app, state, gen);
    if !was_following {
        if let Some(acc) = hex_to_account(&hex) {
            let app = app.clone();
            crate::platform::spawn("kamelio-follow-notice", move || {
                use tauri::Manager;
                let state = app.state::<AppState>();
                let _ = send_follow_notice(&state, gen, &acc);
            });
        }
        extras::spawn_refresh_follows_if_published(state, Some(app));
    }
    Ok(())
}

/// フォローしたことを相手の全端末に伝える(本文の無い E2EE メッセージ。相手以外には
/// 誰がフォローしたかは見えない)。
pub(crate) fn send_follow_notice(
    state: &AppState,
    gen: u64,
    account: &AccountId,
) -> Result<(), String> {
    let self_hex = with_same_client(state, gen, |c| Ok(hex_encode(&c.account().account_id())))?;
    send_app_meta(
        state,
        gen,
        account,
        AppMeta {
            follow: Some(self_hex),
            ..Default::default()
        },
        SendPolicy::Normal,
    )
    .and_then(|outcome| match outcome {
        MetaSendOutcome::Sent => Ok(()),
        MetaSendOutcome::NotSendable => Err("notice not sendable".into()),
    })
}

/// フォロー解除を相手に伝える(相手のフォロワー一覧から外れる)。
pub(crate) fn send_unfollow_notice(
    state: &AppState,
    gen: u64,
    account: &AccountId,
) -> Result<(), String> {
    let self_hex = with_same_client(state, gen, |c| Ok(hex_encode(&c.account().account_id())))?;
    send_app_meta(
        state,
        gen,
        account,
        AppMeta {
            unfollow: Some(self_hex),
            ..Default::default()
        },
        SendPolicy::Normal,
    )
    .and_then(|outcome| match outcome {
        MetaSendOutcome::Sent => Ok(()),
        MetaSendOutcome::NotSendable => Err("notice not sendable".into()),
    })
}

/// メタ通知の送信結果。`Switched` はエラー文字列で表し、送信不能と通信失敗を
/// 呼び出し側で区別できるようにする(既読通知は送信不能を成功と混同しない)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MetaSendOutcome {
    Sent,
    NotSendable,
}

/// 本文の無い E2EE メッセージ(アプリのメタ情報だけ)を相手の全端末に送る。
/// 永続化規律: 暗号化 → 永続化 → 預け入れ。`gen` は操作を始めたときのアカウントの世代で、
/// 切り替わっていたら何も送らない(別アカウントの端末から、元のアカウントの名乗りや投稿の
/// キーを送ると、相手に 2 つのアカウントの結びつきが分かってしまう)。
pub(crate) fn send_app_meta(
    state: &AppState,
    gen: u64,
    account: &AccountId,
    meta: AppMeta,
    policy: SendPolicy,
) -> Result<MetaSendOutcome, String> {
    send_app_meta_impl(state, gen, account, meta, None, policy, || {})
}

/// `copy_meta` を渡すと、自分の別端末へも写しを送る(sync_peer 入りのメタ。
/// DM 本文の写しと同じ仕組み)。写しの失敗は送信自体の成否に影響させない —
/// 相手への伝達が主目的で、自分の端末は後の DM でも収束する。
pub(crate) fn send_app_meta_impl(
    state: &AppState,
    gen: u64,
    account: &AccountId,
    meta: AppMeta,
    copy_meta: Option<AppMeta>,
    policy: SendPolicy,
    before_encrypt: impl FnOnce(),
) -> Result<MetaSendOutcome, String> {
    let own = own_node_addrs(state);
    // 世代と送信設定を同じ persist_lock の下で読む。切り替え途中に旧世代の宛先を
    // 新しいアカウントのノードへ問い合わせない。
    let (nodes, revoked, self_info, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(ACCOUNT_SWITCHED.into());
        }
        if policy == SendPolicy::ReadReceipt && !read_receipts_enabled_locked(state)? {
            return Err(READ_RECEIPTS_DISABLED.into());
        }
        let (nodes, revoked, has_other, route) = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| {
                (
                    effective_nodes(&d, &own),
                    d.device_revoked,
                    !d.own_devices.is_empty(),
                    NetRoute::from_data(&d),
                )
            })?;
        // 自分の端末の情報は写しを送るときだけ読む(既読通知のたびにクライアントの
        // ロックを取らない)。
        let self_info = if copy_meta.is_some() && has_other {
            with_same_client(state, gen, |c| {
                Ok(Some((
                    c.account().account_id(),
                    c.account().device().device_id(),
                )))
            })?
        } else {
            None
        };
        (nodes, revoked, self_info, route)
    };
    if revoked || nodes.is_empty() {
        return Ok(MetaSendOutcome::NotSendable);
    }
    let now = now();
    // 写しを送る用途では、相手の端末が見つからなくても自分の端末へは届けにいく
    // (自分の端末間の収束を相手の到達可能性に依存させない)。写しの無い用途
    // (既読通知など)では従来どおり相手の発見失敗 = 送信失敗。
    let jobs = match discover_peer_devices(state, &nodes, account, now, route) {
        Ok(js) => js,
        Err(e) if copy_meta.is_none() => return Err(e),
        Err(_) => Vec::new(),
    };
    // 自分の別端末への写し(§18)。見つからなくても送信は続ける(DM と同じ扱い)。
    let own_jobs: Vec<PeerJob> = match (&copy_meta, self_info) {
        (Some(_), Some((self_acc, own_dev))) => discover_peer_devices(state, &nodes, &self_acc, now, route)
            .map(|js| {
                js.into_iter()
                    .filter(|j| j.peer.device_id != own_dev)
                    .collect()
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let meta = meta.encode();
    let copy_meta = copy_meta.map(|m| m.encode());
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    let mut copies: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    {
        // 暗号化と永続化を、アカウントの差し替えと同じロックの下で続けて行う。
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        before_encrypt();
        if policy == SendPolicy::ReadReceipt && !read_receipts_enabled_locked(state)? {
            return Err(READ_RECEIPTS_DISABLED.into());
        }
        // 事前確認のあとでノードが消えた・端末が解除された場合も、暗号化前に
        // 送信不能として返す。成功と誤認して既読水位を捨てないための区別。
        let not_sendable = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| d.device_revoked || effective_nodes(&d, &own).is_empty())?;
        if not_sendable {
            return Ok(MetaSendOutcome::NotSendable);
        }
        with_same_client(state, gen, |c| {
            bind_job_session_vks(c, &jobs);
            for job in &jobs {
                if let Ok(blob) = c.send_text_with_app(&job.peer, "", meta.clone(), now) {
                    prepared.push((job.dests.clone(), blob));
                }
            }
            if let Some(cm) = &copy_meta {
                bind_job_session_vks(c, &own_jobs);
                for job in &own_jobs {
                    if let Ok(blob) = c.send_text_with_app(&job.peer, "", cm.clone(), now) {
                        copies.push((job.dests.clone(), blob));
                    }
                }
            }
            Ok(())
        })?;
        // 暗号化した分はすべて永続化する — 写しだけでも進んだラチェットを
        // 巻き戻さない(巻き戻しはメッセージ鍵の再利用に直結する、§15.7)。
        if !prepared.is_empty() || !copies.is_empty() {
            crate::persist_vault_locked(state)?;
        }
    }
    // 永続化後の最初の network commit 直前にも世代を照合する。
    // ここで止めた分は永続化済みだが未配送として扱い、旧アカウントの送信を
    // 切り替え後のプロセスから出さない。
    ensure_generation_current(state, gen)?;
    let expires = now + 30 * 86400;
    // 写しは相手への結果と独立して届けにいく(自分の端末間の収束は相手に依存しない)。
    for (dests, blob) in &copies {
        deposit_to_dests(state, dests, blob, expires, route);
    }
    let mut delivered = 0usize;
    for (dests, blob) in &prepared {
        delivered += deposit_to_dests(state, dests, blob, expires, route);
    }
    if prepared.is_empty() {
        return Err("notice not encrypted".into());
    }
    // 相手のどの端末にも預けられなかったら失敗(呼び出し側が試し直せるように)。
    if delivered == 0 {
        return Err("notice not delivered".into());
    }
    Ok(MetaSendOutcome::Sent)
}

/// 送る途中でアカウントが切り替わった(以後の通知も送らない)。
pub(crate) const ACCOUNT_SWITCHED: &str = "account switched";

/// 1 回の受信で確かめる通知(フォロー・反応)の上限(確かめるにはノードへの問い合わせが要る)。
pub(crate) const MAX_FOLLOW_CHECKS: usize = 16;
/// 相手からの通知で確かめた投稿の保持上限。
pub(crate) const MAX_INBOUND: usize = 600;
/// inbound のうち投票投稿が使える枠。残りはいいね・返信・削除などに残す。
pub(crate) const MAX_INBOUND_VOTES: usize = 240;
/// 1 件の poll への投票が inbound に残る数(他の poll の通知を押し出さない)。
pub(crate) const MAX_INBOUND_VOTES_PER_TARGET: usize = 64;
/// 同じ投票者・対象の操作を残す数(自分側の VoteOp と同じ考え方)。
pub(crate) const MAX_INBOUND_VOTES_PER_AUTHOR_TARGET: usize = 4;
/// 確かめた削除の対象の保持数(同一性キー)。超えたら古いものから忘れる。
/// 削除はめったにない操作なので、反応よりずっと大きな枠で十分に効く。
// 保護レーン(実績のある削除 — 手元の投稿を実際に消した、またはフォロー中の
// 著者のもの)は大きく。投機的レーン(対象未知のフォロー外のもの)は小さく
// 分けて、シビルによる量産で保護レーンを追い出せないようにする。
pub(crate) const MAX_INBOUND_DELETED: usize = 2048;
pub(crate) const MAX_INBOUND_DELETED_SPECULATIVE: usize = 256;
pub(crate) const MAX_INBOUND_DELETED_SPECULATIVE_PER_AUTHOR: usize = 16;

/// 同一性キー(authorHex.deviceHex.postIdHex)の形を緩く検査する。
pub(crate) fn valid_identity_key(x: &str) -> bool {
    if x.len() > 180 {
        return false;
    }
    let mut it = x.split('.');
    let hexish = |s: &str| !s.is_empty() && s.len() <= 96 && s.bytes().all(|b| b.is_ascii_hexdigit());
    matches!(it.next(), Some(a) if hexish(a))
        && matches!(it.next(), Some(dev) if hexish(dev))
        && matches!(it.next(), Some(id) if hexish(id))
        && it.next().is_none()
}

/// 削除が記録されているか(保護・投機の両レーン)。
pub(crate) fn is_inbound_deleted(d: &AppData, id: &str) -> bool {
    d.inbound_deleted.iter().any(|x| x == id)
        || d.inbound_deleted_speculative.iter().any(|x| x == id)
}
/// 削除記録の著者ごとの上限(1 人の攻撃者で全体を追い出せないように)。
pub(crate) const MAX_INBOUND_DELETED_PER_AUTHOR: usize = 64;

/// 確かめられなかった通知を試し直す回数の上限(ノードにまだ届いていない・接続できない
/// だけのことがあるので、すぐには捨てない。偽の名乗りはこの回数で消える)。
const CLAIM_MAX_ATTEMPTS: u32 = 6;

/// 確かめられなかった回数に応じた次の試行までの間隔(秒)。
/// 短めに回して、通知タブを開けばすぐ取り戻せるようにする(上限は 5 分)。
fn claim_backoff_secs(attempts: u32) -> u64 {
    match attempts {
        0 | 1 => 15,
        2 => 30,
        3 => 60,
        4 => 120,
        _ => 300,
    }
}

fn claim_backoff(attempts: u32) -> u64 {
    if cfg!(test) {
        return 0; // テストでは試し直しをすぐ行う
    }
    claim_backoff_secs(attempts)
}

/// 接続不可・途中切断・通信を試みていない(キャッシュ/メモだけで判定した)未検証の
/// 再試行までの間隔(秒)。通信できなかっただけで、試行回数は消費しない。
const CLAIM_TRANSIENT_RETRY_SECS: u64 = 15;

/// 強制再試行(通知タブ表示時・可視復帰時)で同じクレームを続けて叩かない最短間隔(秒)。
const CLAIM_FORCE_MIN_INTERVAL_SECS: u64 = 5;

/// 1 クレームの試し直し状態。プロセス内だけに持つ
/// (再起動すると数え直すが、待ち行列の上限と試行回数の上限で有界)。
#[derive(Clone, Copy)]
struct ClaimRetry {
    /// 確かめられなかった回数(通信できなかっただけの回は数えない)。
    attempts: u32,
    /// 次に自動で試してよい時刻。
    next: u64,
    /// 最後に試した時刻(強制再試行の間引きに使う)。
    last: u64,
}

/// 次にこのクレームを試してよいか。
fn claim_retry_due(retry: Option<&ClaimRetry>, now_t: u64, force: bool, force_min: u64) -> bool {
    match retry {
        None => true,
        Some(r) => {
            r.next <= now_t || (force && now_t.saturating_sub(r.last) >= force_min)
        }
    }
}

fn transient_retry_secs() -> u64 {
    if cfg!(test) {
        0
    } else {
        CLAIM_TRANSIENT_RETRY_SECS
    }
}

fn force_retry_min_interval() -> u64 {
    if cfg!(test) {
        0
    } else {
        CLAIM_FORCE_MIN_INTERVAL_SECS
    }
}

/// 未検証だったクレームの次の試し直し状態を決める。None なら試行上限に達して
/// 待ち行列から外す。`transient` は接続不可など通信できなかっただけの未検証で、
/// このときは確かめられなかった回数を消費しない。
fn next_claim_retry(prev: Option<&ClaimRetry>, now_t: u64, transient: bool) -> Option<ClaimRetry> {
    if transient {
        return Some(ClaimRetry {
            attempts: prev.map_or(0, |x| x.attempts),
            next: now_t.saturating_add(transient_retry_secs()),
            last: now_t,
        });
    }
    let attempts = prev.map_or(0, |x| x.attempts) + 1;
    if attempts >= CLAIM_MAX_ATTEMPTS {
        return None;
    }
    Some(ClaimRetry {
        attempts,
        next: now_t.saturating_add(claim_backoff(attempts)),
        last: now_t,
    })
}

/// 試し直しの状態(クレーム → 回数・次回・最終試行)。プロセス内だけに持つ。
fn claim_retries() -> &'static std::sync::Mutex<HashMap<Claim, ClaimRetry>> {
    static R: std::sync::OnceLock<std::sync::Mutex<HashMap<Claim, ClaimRetry>>> =
        std::sync::OnceLock::new();
    R.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// 相手からの通知(確かめる前の名乗り)。
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum Claim {
    /// フォロー(名乗ったアカウント, 送信端末の検証鍵)。
    Follow(String, String),
    /// フォロー解除(同上)。
    Unfollow(String, String),
    /// 反応(相手の投稿のキー, 送信端末の検証鍵)。
    Notice(String, String),
    /// 連絡先でない相手からの DM の送信者の名乗り(アカウント, 送信端末の検証鍵)。
    DmSender(String, String),
    /// グループ招待者の名乗り(グループ, アカウント, 送信端末の検証鍵)。
    /// 返信前の相手からの招待では、招待者が名乗りのアカウントのものかを
    /// 端末リストで確かめてから「確かめ済み」にする。
    GroupInviter(String, String, String),
}

/// 名乗ったアカウントの期限内の端末リストに送信端末の鍵が載っていれば、その端末 ID(16 進)を返す。
/// キャッシュに載っていない新しい端末の可能性があるため、不一致時は 1 度だけ最新を取り直す。
/// 名乗ったアカウントの期限内の端末リストに、送信端末の鍵が載っていればその端末リストを返す。
fn verified_sender_device_list(
    state: &AppState,
    conns: &mut NodeConns,
    acc: &AccountId,
    vk_hex: &str,
) -> Option<kamelio_core::objects::DeviceList> {
    // 拒否されたアカウント等、端末リストが取得できない相手を同じ処理の中で
    // 何度も問い合わせ直さない。
    if missing_device_list_cached(state, acc) {
        return None;
    }
    let memo = (*acc, vk_hex.to_string());
    if conns.failed_senders.contains(&memo) {
        return None;
    }
    let has_vk = |l: &kamelio_core::objects::DeviceList| -> bool {
        now() < l.expires_at
            && l.devices
                .iter()
                .any(|d| hex_encode(&d.verify_key) == vk_hex)
    };
    let mut saw_list = false;
    if let Some(l) = device_vk(state, conns, acc) {
        saw_list = true;
        if has_vk(&l) {
            return Some(l);
        }
    }
    // device_vk が全ノードを試して取得できず、欠落を記録した場合はここで
    // ノードごとにもう一度問い合わせない。
    if missing_device_list_cached(state, acc) {
        conns.failed_senders.insert(memo);
        return None;
    }
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    for i in 0..conns.addrs.len() {
        let Some(conn) = conns.get(i) else { continue };
        if let Ok(Some((l, _))) = fetch_device_list_fresh(state, conn, acc, gen) {
            saw_list = true;
            if has_vk(&l) {
                return Some(l);
            }
        }
    }
    if !saw_list && !conns.all_dead() {
        note_missing_device_list(state, acc);
    }
    conns.failed_senders.insert(memo);
    None
}

/// 名乗ったアカウントの期限内の端末リストに、送信端末の鍵が載っているか。
fn sender_in_device_list(
    state: &AppState,
    conns: &mut NodeConns,
    acc: &AccountId,
    vk_hex: &str,
) -> bool {
    verified_sender_device_list(state, conns, acc, vk_hex).is_some()
}

/// 表示名キャッシュを書く viewer とセッション世代。キャッシュはプロセス共有なので、
/// ネットワーク問い合わせの開始時に確定した viewer へだけ書き、途中で世代が変わった
/// ときは書かない。
pub(crate) struct ViewerScope {
    pub(crate) gen: u64,
    pub(crate) viewer_hex: String,
    pub(crate) route: NetRoute,
}

impl ViewerScope {
    pub(crate) fn capture(state: &AppState) -> Result<Self, String> {
        // アカウントの差し替えは persist_lock の下で行われる。同じロックの下で世代・
        // viewer・通信経路を一緒に読み、新しい世代に古い viewer を組み合わせない。
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let viewer_hex = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))?;
        let route = state
            .app_data
            .lock()
            .map(|d| NetRoute::from_data(&d))
            .map_err(|_| "lock poisoned")?;
        Ok(Self { gen, viewer_hex, route })
    }

    fn is_current(&self, state: &AppState) -> bool {
        state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == self.gen
    }
}

fn remember_display_for_viewer(
    state: &AppState,
    scope: &ViewerScope,
    hex: &str,
    name: &str,
    avatar: &str,
) {
    // 世代の確認と書き込みを persist_lock でアカウント切り替えと直列化する。
    // 確認の直後に切り替わると、古い viewer の問い合わせ結果が切り替え後の
    // キャッシュへ残りうる。
    let Ok(_persist) = state.persist_lock.lock() else {
        return;
    };
    if !scope.is_current(state) {
        return;
    }
    if name.is_empty() {
        extras::remember_name_miss(&scope.viewer_hex, hex);
    } else {
        extras::remember_identity(&scope.viewer_hex, hex, name, avatar);
    }
}

/// ルート鍵で検証したプロフィールの表示名とアバター(開始時の viewer の一時記憶にも入れる)。
pub(crate) fn fetch_display(
    state: &AppState,
    conns: &mut NodeConns,
    acc: &AccountId,
    scope: &ViewerScope,
) -> Option<(String, String)> {
    for i in 0..conns.addrs.len() {
        let Some(conn) = conns.get(i) else { continue };
        let Ok(Some(root)) = cached_root_key(state, conn, acc) else {
            continue;
        };
        if let Ok(Some(p)) = Client::fetch_profile_full(conn, acc, &root) {
            let name: String = p.display_name.chars().take(MAX_PROFILE_CHARS).collect();
            let avatar = p
                .avatar_ref
                .filter(|r| media::is_image_ref(r))
                .unwrap_or_default();
            remember_display_for_viewer(state, scope, &hex_encode(acc), &name, &avatar);
            return Some((name, avatar));
        }
    }
    remember_display_for_viewer(state, scope, &hex_encode(acc), "", "");
    None
}

/// 反応の通知で知らされた投稿を、送信端末の鍵と署名で確かめて取る。
fn fetch_noticed_post(
    state: &AppState,
    conns: &mut NodeConns,
    k: &PostKey,
    vk_hex: &str,
) -> Option<CachedPost> {
    let list =
        device_vk_for(state, conns, &k.author, Some(&k.device)).filter(|l| now() < l.expires_at)?;
    let entry = list.devices.iter().find(|d| d.device_id == k.device)?;
    if hex_encode(&entry.verify_key) != vk_hex {
        return None; // 投稿した端末以外からの通知は受け付けない
    }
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

fn vote_target_of(p: &CachedPost) -> Option<String> {
    if !p.body.is_empty() {
        return None;
    }
    // 投票は vt: の参照だけを 1 件持つ投稿だけ。複数の vt: はもちろん、他の
    // 参照(ul:・dl: 等)との抱き合わせも投票として扱わない — 抱き合わせると
    // 関わり判定(ul: で自分に関わる装作)や受付のゲート(削除の記録で通過)を
    // 潜って、投票の受付枠の検査を正当な票以外に使わせられる(集計側も同じ規則)。
    if p.refs.len() != 1 {
        return None;
    }
    p.refs.iter().find_map(|r| {
        r.strip_prefix(REF_VOTE)
            .and_then(split_vote_ref)
            .map(|(target, _)| target.to_string())
    })
}

fn post_stamp(p: &CachedPost) -> (u64, u64, String) {
    (p.created_at, p.device_sequence, p.device_hex.clone())
}

fn followed_author(d: &AppData, author: &str) -> bool {
    d.contacts
        .iter()
        .any(|c| c.follow && c.account_hex == author)
}

fn oldest_inbound_position(d: &AppData, positions: &[usize]) -> Option<usize> {
    positions
        .iter()
        .copied()
        .min_by_key(|pos| post_stamp(&d.inbound[*pos]))
}

fn inbound_vote_positions(d: &AppData) -> Vec<usize> {
    d.inbound
        .iter()
        .enumerate()
        .filter_map(|(i, p)| vote_target_of(p).map(|_| i))
        .collect()
}

fn inbound_vote_evict_position(d: &AppData, positions: &[usize]) -> Option<usize> {
    // フォローしている著者の投票は残し、まずフォロー外の古いものを落とす。
    positions
        .iter()
        .copied()
        .find(|i| !followed_author(d, d.inbound[*i].author_hex.as_str()))
        .or_else(|| positions.first().copied())
}

fn prune_inbound(d: &mut AppData) {
    loop {
        let vote_positions = inbound_vote_positions(d);
        if vote_positions.len() <= MAX_INBOUND_VOTES {
            break;
        }
        let Some(pos) = inbound_vote_evict_position(d, &vote_positions) else {
            break;
        };
        d.inbound.remove(pos);
    }
    while d.inbound.len() > MAX_INBOUND {
        let vote_positions = inbound_vote_positions(d);
        let votes = vote_positions.len();
        let nonvotes = d.inbound.len() - votes;
        let nonvote_cap = MAX_INBOUND.saturating_sub(MAX_INBOUND_VOTES);
        let pos = if votes > MAX_INBOUND_VOTES {
            inbound_vote_evict_position(d, &vote_positions)
        } else if nonvotes > nonvote_cap {
            d.inbound
                .iter()
                .position(|p| vote_target_of(p).is_none())
        } else {
            Some(0)
        };
        let Some(pos) = pos else { break };
        d.inbound.remove(pos);
    }
}

/// 確かめた投稿を inbound に入れる。投票だけが全体を埋めないように、
/// 種類ごとの枠と対象ごとの上限を先に適用する。
pub(crate) fn vote_target_of_pub(p: &CachedPost) -> Option<String> {
    vote_target_of(p)
}

pub(crate) fn find_cached_full_pub(
    d: &AppData,
    foreign: &std::collections::VecDeque<CachedPost>,
    key: &str,
) -> Option<(CachedPost, bool)> {
    find_cached_full(d, foreign, key)
}

/// 著者一致の dl: 参照の対象(同一性キー)。削除は対象の著者本人だけが
/// 出せる — 第三者の投稿に書かれた他人の投稿への dl: は無効で、記録にも使わない。
pub(crate) fn author_valid_delete_targets_pub(p: &CachedPost) -> Vec<String> {
    author_valid_delete_targets(p)
}

/// cached_identity の公開版(タイムライン同期のフィルタから使う)。
pub(crate) fn cached_identity_pub(p: &CachedPost) -> String {
    cached_identity(p)
}

/// record_deletions_in の公開版(タイムライン同期から使う)。
pub(crate) fn record_deletions_pub(d: &mut AppData, targets: &[String]) -> bool {
    record_deletions_in(d, targets)
}

/// ネットワーク取得で確かめた著者の削除を、世代を確認して記録・永続化する。
fn record_deletions_for_viewer(
    state: &AppState,
    scope: &ViewerScope,
    targets: &[String],
) -> Result<(), String> {
    if targets.is_empty() {
        return Ok(());
    }
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if !scope.is_current(state) {
        return Err(ACCOUNT_SWITCHED.into());
    }
    let changed = with_app_data(state, |d| record_deletions_in(d, targets))?;
    if changed {
        crate::persist_vault_locked(state)?;
    }
    Ok(())
}

fn author_valid_delete_targets(p: &CachedPost) -> Vec<String> {
    p.refs
        .iter()
        .filter_map(|r| r.strip_prefix(REF_DELETE))
        .filter(|t| t.split('.').next() == Some(p.author_hex.as_str()))
        .map(identity_of_post_key)
        .collect()
}

/// 確かめた削除を記録し、対象が inbound にあれば除く。削除の投稿自体が
/// 待ち行列から押し出されても取消しが巻き戻らないよう、対象の同一性を
/// 有界に保つ。戻り値は記録・除去のあったか。
///
/// 間引きは著者ごと: 削除は対象の著者本人にしか出せないので、1 人の攻撃者が
/// 自分の投稿への削除を量産しても追い出せるのは自分の分まで。著者の枠を
/// 超えた分はその著者の古いものから落とし、全体の上限では全体で古いものを落とす。
/// (攻撃者が自分の取消しの記録を自分で追い出して自分の票を復活させることは
/// 防げないが、それは自業自得で第三者の取消しは守られる)
fn record_deletions_in(d: &mut AppData, targets: &[String]) -> bool {
    let mut changed = false;
    for t in targets {
        if !valid_identity_key(t) {
            continue;
        }
        // 手元の投稿を実際に消す実績のある削除は保護レーンへ。対象が未知の
        // フォロー外のものは投機的レーン(小さい共有枠)へ — シビルが架空の
        // 対象への削除を量産しても、実績のある取消しの記録は追い出せない。
        let mut removed = false;
        let before = d.inbound.len();
        d.inbound.retain(|x| cached_identity(x) != *t);
        removed |= d.inbound.len() != before;
        // タイムラインからも消す — 残っていると記録を失ったときに集計で
        // 復活する。同期側でも記録済みのものは再投入しない(fetch_timeline)。
        let before_tl = d.timeline.len();
        d.timeline.retain(|x| cached_identity(x) != *t);
        removed |= d.timeline.len() != before_tl;
        changed |= removed;

        let author = t.split('.').next().unwrap_or("");
        let followed = d.contacts.iter().any(|c| c.account_hex == author && c.follow);
        let protected = removed || followed;

        // 既に保護レーンにあるなら何もしない。投機的レーンにあり、今回
        // 保護の条件を満たすなら昇格させる。
        if d.inbound_deleted.iter().any(|x| x == t) {
            continue;
        }
        let in_spec = d.inbound_deleted_speculative.iter().position(|x| x == t);
        if protected {
            if let Some(i) = in_spec {
                d.inbound_deleted_speculative.remove(i);
            }
            d.inbound_deleted.push(t.clone());
        } else if in_spec.is_none() {
            d.inbound_deleted_speculative.push(t.clone());
        } else {
            continue;
        }
        changed = true;
    }
    prune_deletion_lane(
        &mut d.inbound_deleted,
        MAX_INBOUND_DELETED_PER_AUTHOR,
        MAX_INBOUND_DELETED,
    );
    prune_deletion_lane(
        &mut d.inbound_deleted_speculative,
        MAX_INBOUND_DELETED_SPECULATIVE_PER_AUTHOR,
        MAX_INBOUND_DELETED_SPECULATIVE,
    );
    changed
}

/// レーンの間引き。著者ごとの枠を新しいものから数えて超えた古いものを落とし、
/// 全体の上限では全体で古いものを落とす。(攻撃者が自分の取消しの記録を自分で
/// 追い出して自分の票を復活させることは防げないが、それは自業自得で
/// 第三者の取消しは守られる)
fn prune_deletion_lane(lane: &mut Vec<String>, per_author: usize, total: usize) {
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let mut drop_flags = vec![false; lane.len()];
    for (i, x) in lane.iter().enumerate().rev() {
        let author = x.split('.').next().unwrap_or("");
        let n = counts.entry(author).or_insert(0);
        *n += 1;
        if *n > per_author {
            drop_flags[i] = true;
        }
    }
    let mut idx = 0;
    lane.retain(|_| {
        let keep = !drop_flags[idx];
        idx += 1;
        keep
    });
    if lane.len() > total {
        let drop = lane.len() - total;
        lane.drain(..drop);
    }
}

fn insert_inbound(d: &mut AppData, p: &CachedPost) -> bool {
    // 削除が確かめられている投稿は入れない(取消し済みの投票の再通知で
    // 復活させない)。著者一致の削除は受け取った時点で記録して適用する。
    let pid = cached_identity(p);
    if is_inbound_deleted(d, &pid) {
        return false;
    }
    let del = author_valid_delete_targets(p);
    if !del.is_empty() {
        record_deletions_in(d, &del);
    }
    if let Some(target) = vote_target_of(p) {
        // 対象の枠は同一性で数える。連番の異なる表記で枠を倍にできないように。
        let target_id = identity_of_post_key(&target);
        let same_target_as = |x: &CachedPost| {
            vote_target_of(x).is_some_and(|t| identity_of_post_key(&t) == target_id)
        };
        let same_author: Vec<usize> = d
            .inbound
            .iter()
            .enumerate()
            .filter_map(|(i, x)| {
                (x.author_hex == p.author_hex && same_target_as(x)).then_some(i)
            })
            .collect();
        if same_author.len() >= MAX_INBOUND_VOTES_PER_AUTHOR_TARGET {
            let Some(oldest) = oldest_inbound_position(d, &same_author) else {
                return false;
            };
            if post_stamp(&d.inbound[oldest]) >= post_stamp(p) {
                return false;
            }
            d.inbound.remove(oldest);
        }
        let same_target: Vec<usize> = d
            .inbound
            .iter()
            .enumerate()
            .filter_map(|(i, x)| same_target_as(x).then_some(i))
            .collect();
        if same_target.len() >= MAX_INBOUND_VOTES_PER_TARGET {
            // 犠牲者はフォロー外のものを優先する。スタンプは署名者の自己申告なので、
            // 未来日付でフォロー済みの投票を押し出させない。
            let untrusted: Vec<usize> = same_target
                .iter()
                .copied()
                .filter(|i| !followed_author(d, d.inbound[*i].author_hex.as_str()))
                .collect();
            let victim = if untrusted.is_empty() {
                oldest_inbound_position(d, &same_target)
            } else {
                oldest_inbound_position(d, &untrusted)
            };
            let Some(victim) = victim else { return false };
            let new_followed = followed_author(d, p.author_hex.as_str());
            let victim_followed = followed_author(d, d.inbound[victim].author_hex.as_str());
            let displace = if new_followed && !victim_followed {
                true
            } else if new_followed == victim_followed {
                post_stamp(&d.inbound[victim]) < post_stamp(p)
            } else {
                false
            };
            if !displace {
                return false;
            }
            d.inbound.remove(victim);
        }
    }
    d.inbound.push(p.clone());
    prune_inbound(d);
    true
}

/// 投票対象を確かめた結果。
enum VoteTargetCheck {
    Valid,
    Invalid,
    Unverified,
}

/// 投票の対象が実在する poll かを調べる。手元に確定した写しがあればそれを使い、
/// 古いブックマークの不完全な写しや未所持ならノードから取って署名を確かめる。
/// 対象が poll でも、投票自体が無効(締切を超えた自己申告の時刻・存在しない選択肢)
/// なら受理しない — 集計に乗らない無効な票で対象ごとの枠を埋め、正当な
/// フォロー外の票を押し出させない。
fn check_vote_target(
    ctx: &ClaimCtx,
    conns: &mut NodeConns,
    target: &str,
    vote: &CachedPost,
) -> VoteTargetCheck {
    let Some(k) = parse_post_key(target) else {
        return VoteTargetCheck::Invalid;
    };
    let local = {
        let Ok(d) = ctx.state.app_data.lock() else {
            return VoteTargetCheck::Unverified;
        };
        // 削除が記録済みの対象への投票は受け付けない — 作者が取り消した
        // 投票(消されているはずの対象)への票は集計に残らないのに受付枠だけを
        // 食う。自分の削除(deleted_posts)と届いた削除の記録の両方を見る。
        // 同一性は連番を落としたキーで見る(ミラー位置の表記ずれを吸収)。
        let target_id = identity_of_post_key(target);
        let gone = is_inbound_deleted(&d, &target_id)
            || d.deleted_posts.iter().any(|x| {
                identity_of_post_key(x) == target_id || *x == target_id
            });
        if gone {
            return VoteTargetCheck::Invalid;
        }
        let Ok(foreign) = ctx.state.foreign_posts.lock() else {
            return VoteTargetCheck::Unverified;
        };
        find_cached_full(&d, &foreign, target)
    };
    // 対象の照合は同一性(著者・端末・post_id)で行う。キー連番は配置の詳細で
    // アプリと CLI で 1 ずれ、第三者のミラーで同じ投稿が両方の位置に置かれうる。
    // 連番で厳密に比較すると、ミラー側の表記で届いた正当な投票を作者が捨ててしまう。
    let id = identity_of_post_key(target);
    let usable = |p: &CachedPost| -> bool {
        let Some(poll) = &p.poll else { return false };
        if cached_identity(p) != id {
            return false;
        }
        if vote.created_at > poll.end {
            return false;
        }
        // 選択肢は vt: 参照の tail に入っている。集計と同じ規則で読めなければ無効。
        let Some(rest) = vote.refs.iter().find_map(|r| r.strip_prefix(REF_VOTE)) else {
            return false;
        };
        let Some((_, text)) = split_vote_ref(rest) else {
            return false;
        };
        let Some(choices) = parse_vote_choices(text) else {
            return false;
        };
        vote_choices_valid(poll, &choices)
    };
    match local {
        Some((p, false)) => {
            if usable(&p) {
                VoteTargetCheck::Valid
            } else {
                VoteTargetCheck::Invalid
            }
        }
        Some((_, true)) | None => match fetch_single_post_with_conns(ctx.state, conns, &k) {
            Some(p) => {
                // 取り直した結果は poll の有効・無効に関わらず写しに反映する
                // (「poll なし確定」・期限切れも確定なので、確定しないと
                // 通知のたびに取り直しが走る)。
                // 取れた写しは usable かどうかに関わらず覚える。覚えないと
                // 無効な対象への投票の通知のたびに取り直しが走る(通信の増幅)。
                remember_foreign_for_viewer(ctx.state, ctx.scope, std::slice::from_ref(&p)).ok();
                update_bookmark_from_post(ctx.state, ctx.scope, &p);
                if usable(&p) {
                    VoteTargetCheck::Valid
                } else {
                    VoteTargetCheck::Invalid
                }
            }
            None => VoteTargetCheck::Unverified,
        },
    }
}

/// 投稿が自分に関わるか(自分の投稿への反応・自分へのメンション・関わる投稿の削除)。
fn concerns_me(d: &AppData, p: &CachedPost, self_hex: &str) -> bool {
    p.refs.iter().any(|r| {
        if let Some(a) = r.strip_prefix(REF_MENTION) {
            return a == self_hex;
        }
        if let Some(t) = r.strip_prefix(REF_DELETE) {
            // 著者一致でない dl: は無効(第三者が他人の投稿への削除を書いても
            // 効かない)。無効な参照で待ち行列を埋めさせない。
            if t.split('.').next() != Some(p.author_hex.as_str()) {
                return false;
            }
            let id = identity_of_post_key(t);
            // 対象は通知で入る(inbound)とは限らない。フォロー中の相手の投稿なら
            // タイムライン同期で入っている。どちらにあっても削除は自分に関わる。
            return d
                .timeline
                .iter()
                .chain(d.inbound.iter())
                .any(|x| cached_identity(x) == id);
        }
        if r.starts_with(REF_VOTE) {
            // 複数の vt: や本文つきの vt: は投票ではない(集計と同じ規則)。
            // 投票でないものを投票として関わり判定しない。
            return vote_target_of(p)
                .is_some_and(|t| t.split('.').next() == Some(self_hex));
        }
        [
            REF_REPLY,
            REF_REPOST,
            REF_UNREPOST,
            REF_LIKE,
            REF_UNLIKE,
        ]
        .iter()
        .filter_map(|pre| r.strip_prefix(pre))
        .any(|t| t.split('.').next() == Some(self_hex))
    })
}

/// 待ち行列の通知を確かめて反映する(1 回 MAX_FOLLOW_CHECKS 件まで)。確かめた・無視して
/// よいと分かった分は外す。確かめられなかった分(投稿がまだノードに無い・つながらない)は
/// 間隔を空けて CLAIM_MAX_ATTEMPTS 回まで試し直し、待っている間は後ろの通知を先に処理する。
///
/// 名乗りは信用しない: フォロー・解除は送信端末が名乗ったアカウントの期限内の端末リストに
/// 載っているとき、反応は知らされた投稿をその投稿の端末の鍵で確かめられたときだけ。
#[cfg(test)]
pub(crate) fn process_claims(state: &AppState) -> bool {
    process_claims_with(state, false)
}

/// `force` が true なら、バックオフの待ち時間中でも最後の試行から一定時間が経って
/// いれば試し直す(通知タブを開いたとき・可視復帰時)。試行回数と上限は通常と同じ。
pub(crate) fn process_claims_with(state: &AppState, force: bool) -> bool {
    let own = own_node_addrs(state);
    let Ok(scope) = ViewerScope::capture(state) else {
        return false;
    };
    let t_now = now();
    let force_min = force_retry_min_interval();
    let Ok((nodes, batch)) = state.app_data.lock().map(|d| {
        let retries = claim_retries().lock().ok();
        let due = |c: &Claim| {
            let retry = retries.as_ref().and_then(|r| r.get(c));
            claim_retry_due(retry, t_now, force, force_min)
        };
        // フォロー・解除は、確かめて反映できたものが同じアカウントの前のもの(試し直しを待って
        // いるもの)を置き換える(別の端末からのフォローと解除が続いたとき、前のものを後から
        // 反映して最後の状態を逆にしない)。前のものが済むのを待つことはしない — 確かめられない
        // 偽の名乗りを前に置かれて、本物が試し直しの間ずっと遅れないように。
        let batch: Vec<(Claim, Vec<Claim>)> = d
            .pending_claims
            .iter()
            .enumerate()
            .filter(|(_, c)| due(c))
            .take(MAX_FOLLOW_CHECKS)
            .map(|(i, c)| {
                let earlier = match claim_follow_account(c) {
                    Some(a) => d.pending_claims[..i]
                        .iter()
                        .filter(|p| claim_follow_account(p) == Some(a))
                        .cloned()
                        .collect(),
                    None => Vec::new(),
                };
                (c.clone(), earlier)
            })
            .collect();
        (search_nodes(&d, &own), batch)
    }) else {
        return false;
    };
    if batch.is_empty() || nodes.is_empty() {
        return false;
    }
    let route = scope.route;
    let ctx = ClaimCtx {
        state,
        gen: scope.gen,
        self_hex: scope.viewer_hex.as_str(),
        scope: &scope,
    };
    // 接続はこの回を通して使い回す(つながらない・途中で切れたノードを通知ごとに張り直さない —
    // Tor の接続待ちを件数ぶん繰り返してポーリングを止めない)。
    let mut conns = NodeConns::new(state, &nodes, route);
    // 待ち行列から外すもの(確かめた・無視してよい・置き換えられた・試行の上限に達した)。
    let mut done: Vec<Claim> = Vec::new();
    let mut expired_dm_tags: Vec<String> = Vec::new();
    let mut followers_changed = false;
    for (claim, earlier) in &batch {
        // このクレームの処理中にノードへ接続を試みたか。バッチ内の別クレームの
        // 通信に引きずられないよう、クレームごとに前後の回数で比べる。
        let connect_attempts_before = conns.connect_attempts();
        match process_claim(&ctx, &mut conns, claim, !earlier.is_empty()) {
            outcome @ (ClaimOutcome::Applied | ClaimOutcome::Ignored) => {
                // 反映したフォロー・解除だけが、同じアカウントの前のものを置き換える(確かめずに
                // 無視したもので前の本物を押し出させない)。
                if outcome == ClaimOutcome::Applied
                    && matches!(claim, Claim::Follow(..) | Claim::Unfollow(..))
                {
                    followers_changed = true;
                }
                let superseded: &[Claim] =
                    if outcome == ClaimOutcome::Applied && claim_follow_account(claim).is_some() {
                        earlier
                    } else {
                        &[]
                    };
                if let Ok(mut r) = claim_retries().lock() {
                    r.remove(claim);
                    for e in superseded {
                        r.remove(e);
                    }
                }
                done.push(claim.clone());
                done.extend(superseded.iter().cloned());
                continue;
            }
            ClaimOutcome::Unverified => {}
        }
        // 接続不可・途中切断・このクレームで通信を一度も試みていない(キャッシュ/メモや
        // 負のキャッシュだけで判定した)未検証は、通信できなかっただけの可能性が高い。
        // 試行回数は消費せず短く再試行する。
        let claim_attempted = conns.connect_attempts() != connect_attempts_before;
        let transient = conns.interrupted() || conns.all_dead() || !claim_attempted;
        let now_t = now();
        if let Ok(mut r) = claim_retries().lock() {
            match next_claim_retry(r.get(claim), now_t, transient) {
                Some(entry) => {
                    r.insert(claim.clone(), entry);
                }
                None => {
                    r.remove(claim);
                    done.push(claim.clone());
                    if let Claim::DmSender(_, vk) = claim {
                        expired_dm_tags.push(format!("unknown:{}", &vk[..16.min(vk.len())]));
                    }
                }
            }
        }
        // 途中で切れたノードがあると、以後の通知はそこを当たれず確かめられない。
        // 残りは次の回に回す(上の transient 判定で試行回数は消費していない)。
        if conns.interrupted() {
            break;
        }
    }
    // 待ち行列から消えた通知の試し直しの状態を残さない(有界に保つ)。この掃除を
    // 後ろの早期 return より先にやらないと、確かめられない通知が次々に入るとき
    // 試し直しの表が際限なく育つ。あわせて表自体にも上限をかける
    // (掃除が間に合わない間に入った分でメモリを圧迫しない)。
    if let Ok(d) = state.app_data.lock() {
        if let Ok(mut r) = claim_retries().lock() {
            r.retain(|c, _| d.pending_claims.contains(c));
            const MAX_CLAIM_RETRIES: usize = 4 * 256; // pending の上限の 4 倍まで
            while r.len() > MAX_CLAIM_RETRIES {
                let Some(oldest) = r.iter().max_by_key(|(_, x)| x.next).map(|(c, _)| c.clone()) else {
                    break;
                };
                r.remove(&oldest);
            }
        }
    }
    let has_unverified = state
        .app_data
        .lock()
        .map(|d| !d.unverified_dm_reads.is_empty())
        .unwrap_or(false);
    if done.is_empty() && !has_unverified {
        return false;
    }
    // 外す分を待ち行列から外し、反映した内容と一緒に永続化する。
    let read_advanced = {
        let Ok(_persist) = state.persist_lock.lock() else {
            return false;
        };
        if !ctx.same_session() {
            return false; // 途中でアカウントが切り替わった(別アカウントの Vault に混ぜない)
        }
        let mut changed = !done.is_empty();
        let mut read_advanced = false;
        if let Ok((advanced, unverified_changed)) = with_app_data(state, |d| {
            d.pending_claims.retain(|c| !done.contains(c));
            // dm_open=false で一時保管したまま検証上限に達した未確認 DM は破棄する。
            if !d.dm_open && !expired_dm_tags.is_empty() {
                d.messages
                    .retain(|m| !expired_dm_tags.contains(&m.peer_hex));
            }
            let before = d.unverified_dm_reads.len();
            let advanced = apply_verified_pending_dm_reads(d);
            let pending_senders: Vec<(String, String)> = d
                .pending_claims
                .iter()
                .filter_map(|c| match c {
                    Claim::DmSender(a, vk) => Some((a.clone(), vk.clone())),
                    _ => None,
                })
                .collect();
            d.unverified_dm_reads.retain(|p| {
                pending_senders
                    .iter()
                    .any(|(a, vk)| *a == p.account_hex && unknown_tag_matches_vk(&p.tag, vk))
            });
            (advanced, before != d.unverified_dm_reads.len())
        }) {
            read_advanced = advanced;
            changed |= unverified_changed;
        }
        if changed {
            let _ = crate::persist_vault_locked(state);
        }
        read_advanced
    };
    if followers_changed && ctx.same_session() {
        // フォロワー一覧が変わった。公開設定がオンならプロフィール拡張も出し直す
        // (これをしないと、新しいフォロワーや解除が次の定期再公開まで反映されない)。
        extras::spawn_refresh_follows_if_published(state, None);
    }
    read_advanced
}

struct ClaimCtx<'a> {
    state: &'a AppState,
    gen: u64,
    self_hex: &'a str,
    scope: &'a ViewerScope,
}

impl ClaimCtx<'_> {
    fn same_session(&self) -> bool {
        self.state
            .session_gen
            .load(std::sync::atomic::Ordering::SeqCst)
            == self.gen
    }

    /// 同じアカウントのままなら手元のデータを書き換える。
    fn update(&self, f: impl FnOnce(&mut AppData)) {
        if let Ok(_persist) = self.state.persist_lock.lock() {
            if self.same_session() {
                let _ = with_app_data(self.state, f);
            }
        }
    }
}

/// フォロー・解除の名乗りのアカウント(反応の通知は None)。
fn claim_follow_account(c: &Claim) -> Option<&str> {
    match c {
        Claim::Follow(a, _) | Claim::Unfollow(a, _) => Some(a.as_str()),
        Claim::Notice(..) | Claim::DmSender(..) | Claim::GroupInviter(..) => None,
    }
}

/// 1 件の通知を確かめた結果。
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClaimOutcome {
    /// 送り手を確かめて反映した(フォロー・解除なら同じアカウントの前のものを置き換える)。
    Applied,
    /// 無視してよい(既知・ブロック中・形の誤り・自分に関わらない)。確かめていないので
    /// 前のものは置き換えない。
    Ignored,
    /// 確かめられなかった(ノードから取れなかった・送り手が端末リストに無い)。
    Unverified,
}

/// 1 件の通知を確かめて反映する。`earlier_pending` は同じアカウントのフォロー・解除が前に
/// 待っているか(そのときは今の状態と同じでも確かめて反映する — 前のものを置き換えるため)。
fn process_claim(
    ctx: &ClaimCtx,
    conns: &mut NodeConns,
    claim: &Claim,
    earlier_pending: bool,
) -> ClaimOutcome {
    let state = ctx.state;
    match claim {
        Claim::Follow(acc_hex, vk) | Claim::Unfollow(acc_hex, vk) => {
            let follow = matches!(claim, Claim::Follow(..));
            let Some(acc) = hex_to_account(acc_hex) else {
                return ClaimOutcome::Ignored;
            };
            let skip = state
                .app_data
                .lock()
                .map(|d| {
                    let known = d.followers.iter().any(|f| f.account_hex == *acc_hex);
                    d.blocked.contains(acc_hex) || (follow == known && !earlier_pending)
                })
                .unwrap_or(true);
            if skip {
                return ClaimOutcome::Ignored;
            }
            if !sender_in_device_list(state, conns, &acc, vk) {
                return ClaimOutcome::Unverified;
            }
            let at = now();
            let name = if follow {
                fetch_display(state, conns, &acc, ctx.scope)
                    .map(|(n, _)| n)
                    .unwrap_or_default()
            } else {
                String::new()
            };
            ctx.update(|d| {
                let known = d.followers.iter().any(|f| f.account_hex == *acc_hex);
                if follow && known {
                    return; // 既にフォロワー(前の解除を置き換えるだけ)
                }
                d.followers.retain(|f| f.account_hex != *acc_hex);
                if follow {
                    d.followers.insert(
                        0,
                        extras::Follower {
                            account_hex: acc_hex.clone(),
                            name: name.clone(),
                            at,
                        },
                    );
                    d.followers.truncate(extras::MAX_FOLLOWERS);
                    push_notif(
                        d,
                        Notif {
                            // 解除して再びフォローしたときも、日が変われば知らせる。
                            id: format!("follow:{acc_hex}:{}", at / 86400),
                            kind: "follow".into(),
                            actor_hex: acc_hex.clone(),
                            post_key: String::new(),
                            // 連絡先でない相手の表示名(一覧では連絡先の名前を優先する)。
                            text: name.clone(),
                            at,
                            event_at: 0,
                        },
                    );
                }
            });
            ClaimOutcome::Applied
        }
        Claim::Notice(key, vk) => {
            let Some(k) = parse_post_key(key) else {
                return ClaimOutcome::Ignored;
            };
            let author_hex = hex_encode(&k.author);
            let id = hex_encode(&k.post_id);
            let device_hex = hex_encode(&k.device);
            let key_id = identity_of_post_key(key);
            let skip = state
                .app_data
                .lock()
                .map(|d| {
                    d.blocked.contains(&author_hex)
                        // 削除が確かめられている投稿は確かめ直さない
                        // (再通知のたびにネットワークを叩かない)。
                        || is_inbound_deleted(&d, &key_id)
                        || d.inbound
                            .iter()
                            .any(|p| p.id == id && p.author_hex == author_hex && p.device_hex == device_hex)
                })
                .unwrap_or(true);
            if skip {
                return ClaimOutcome::Ignored;
            }
            let Some(p) = fetch_noticed_post(state, conns, &k, vk) else {
                return ClaimOutcome::Unverified;
            };
            // 著者一致の削除は確かめた時点で記録する。対象がまだ届いていなくても
            // 適用できる(後から届く対象は insert_inbound で弾かれる)ので、
            // 対象の到着を待って試し直す必要はない。届く順序に関わらず
            // 取消しが効き、削除の投稿が押し出されても巻き戻らない。
            let delete_targets = author_valid_delete_targets(&p);
            let relevant = state
                .app_data
                .lock()
                .map(|d| concerns_me(&d, &p, ctx.self_hex))
                .unwrap_or(false);
            if !relevant && delete_targets.is_empty() {
                return ClaimOutcome::Ignored;
            }
            if let Some(target) = vote_target_of(&p) {
                match check_vote_target(ctx, conns, &target, &p) {
                    VoteTargetCheck::Valid => {}
                    VoteTargetCheck::Invalid => return ClaimOutcome::Ignored,
                    VoteTargetCheck::Unverified => return ClaimOutcome::Unverified,
                }
            }
            // 通知に出す名前(連絡先でない相手)。通知しないもの(無関係な
            // 削除の記録など)のためにプロフィールは取りに行かない。
            if relevant && extras::needs_name_lookup(ctx.self_hex, &author_hex) {
                let is_contact = state
                    .app_data
                    .lock()
                    .map(|d| d.contacts.iter().any(|c| c.account_hex == author_hex))
                    .unwrap_or(true);
                if !is_contact {
                    let _ = fetch_display(state, conns, &k.author, ctx.scope);
                }
            }
            ctx.update(|d| {
                if !delete_targets.is_empty() {
                    record_deletions_in(d, &delete_targets);
                }
                let present = !relevant
                    || d.inbound
                        .iter()
                        .any(|x| x.id == p.id && x.author_hex == p.author_hex && x.device_hex == p.device_hex)
                    || insert_inbound(d, &p);
                if present && relevant {
                    notify_from_posts(d, ctx.self_hex, std::slice::from_ref(&p));
                }
            });
            ClaimOutcome::Applied
        }
        Claim::DmSender(acc_hex, vk) => {
            // 連絡先でない相手、または既存連絡先の新しい端末からの DM の名乗り。
            // 端末リストで送信端末の鍵を確かめてから記録し、仮の印のメッセージと通知を移す。
            let Some(acc) = hex_to_account(acc_hex) else {
                return ClaimOutcome::Ignored;
            };
            let tag = format!("unknown:{}", &vk[..16.min(vk.len())]);
            let (skip, is_contact) = state
                .app_data
                .lock()
                .map(|d| {
                    let contact = d.contacts.iter().find(|c| c.account_hex == *acc_hex);
                    let is_contact = contact.is_some();
                    let already_known = contact
                        .is_some_and(|c| c.devices.iter().any(|dev| dev.vk_hex == *vk))
                        || d.sender_map.iter().any(|x| x.tag == tag);
                    let blocked = d.blocked.contains(acc_hex);
                    let disallowed = !d.dm_open && !is_contact;
                    (blocked || already_known || disallowed, is_contact)
                })
                .unwrap_or((true, false));
            if skip {
                return ClaimOutcome::Ignored;
            }
            let Some(dl) = verified_sender_device_list(state, conns, &acc, vk) else {
                return ClaimOutcome::Unverified;
            };
            let fresh_devices: Vec<crate::engine::ContactDevice> = dl
                .devices
                .iter()
                .take(crate::engine::MAX_CONTACT_DEVICES)
                .map(|d| crate::engine::ContactDevice {
                    device_id_hex: hex_encode(&d.device_id),
                    vk_hex: hex_encode(&d.verify_key),
                })
                .collect();
            let name = if is_contact {
                String::new()
            } else {
                fetch_display(state, conns, &acc, ctx.scope)
                    .map(|(n, _)| n)
                    .unwrap_or_default()
            };
            let at = now();
            ctx.update(|d| {
                if let Some(c) = d.contacts.iter_mut().find(|c| c.account_hex == *acc_hex) {
                    // 検証済みの最新端末リストで上書きする(上限維持・失効済み端末の除去)。
                    c.devices = fresh_devices.clone();
                } else {
                    // ネットワーク問い合わせ中に dm_open がオフになっていたら登録・移行しない。
                    if !d.dm_open {
                        return;
                    }
                    // tag(端末鍵の短縮)単位で重複排除する。同じ非連絡先アカウントの 2 台目を
                    // 登録しても 1 台目の解決を消さない。
                    d.sender_map.retain(|x| x.tag != tag);
                    d.sender_map.insert(
                        0,
                        crate::engine::SenderResolution {
                            tag: tag.clone(),
                            account_hex: acc_hex.clone(),
                            name: name.clone(),
                            at,
                        },
                    );
                    d.sender_map.truncate(crate::engine::MAX_SENDER_MAP);
                }
                // 仮の印で届いていたメッセージをこのアカウントの会話に移す。
                let mut latest_migrated: Option<(String, u64)> = None;
                for m in d.messages.iter_mut() {
                    if m.peer_hex == tag {
                        m.peer_hex = acc_hex.clone();
                        if !m.from_me && latest_migrated.as_ref().is_none_or(|(_, t)| m.at >= *t) {
                            latest_migrated = Some((m.body.clone(), m.at));
                        }
                    }
                }
                let migrated_notif = crate::engine::migrate_dm_notif(d, &tag, acc_hex);
                // dm_open=false で静かに保管していた既存連絡先の新端末 DM は、ここで通知を出す/更新する。
                if !migrated_notif {
                    if let Some((body, msg_at)) = latest_migrated {
                        let nid = format!("dm:{acc_hex}");
                        let should_update = d
                            .notifications
                            .iter()
                            .find(|n| n.id == nid)
                            .is_none_or(|n| msg_at >= n.at);
                        if should_update {
                            d.notifications.retain(|n| n.id != nid);
                            push_notif(
                                d,
                                Notif {
                                    id: nid,
                                    kind: "dm".into(),
                                    actor_hex: acc_hex.clone(),
                                    post_key: String::new(),
                                    text: body.chars().take(40).collect(),
                                    at,
                                    event_at: msg_at,
                                },
                            );
                        }
                    }
                }
            });
            ClaimOutcome::Applied
        }
        Claim::GroupInviter(group_hex, acc_hex, vk) => {
            // グループ招待者の名乗り。端末リストで送信端末の鍵を確かめてから
            // 承認待ちの招待を「確かめ済み」にする。確かめないと成り済ましの
            // 招待(知り合いを装った見知らぬ相手)を信用しかねない。
            let Some(acc) = hex_to_account(acc_hex) else {
                return ClaimOutcome::Ignored;
            };
            let skip = state
                .app_data
                .lock()
                .map(|d| {
                    // 回答済み(承認待ちに無い)なら確かめる必要はない。
                    !d.pending_group_invites
                        .iter()
                        .any(|p| p.group_hex == *group_hex)
                        || d.pending_group_invites
                            .iter()
                            .any(|p| p.group_hex == *group_hex && p.verified)
                        || d.blocked.contains(acc_hex)
                })
                .unwrap_or(true);
            if skip {
                return ClaimOutcome::Ignored;
            }
            if !sender_in_device_list(state, conns, &acc, vk) {
                return ClaimOutcome::Unverified;
            }
            ctx.update(|d| {
                if let Some(p) = d
                    .pending_group_invites
                    .iter_mut()
                    .find(|p| p.group_hex == *group_hex)
                {
                    p.verified = true;
                }
                let nid = format!("group_invite:{group_hex}");
                if let Some(n) = d
                    .notifications
                    .iter_mut()
                    .find(|n| n.id == nid && n.actor_hex.is_empty())
                {
                    n.actor_hex = acc_hex.clone();
                }
            });
            ClaimOutcome::Applied
        }
    }
}

/// 連絡先の変更と Vault 永続化を、アカウント差し替えと同じ persist_lock の
/// critical section に入れる。クロージャは (結果, 変更があったか) を返す。
fn update_contacts_for_gen<R>(
    state: &AppState,
    gen: u64,
    f: impl FnOnce(&mut AppData) -> (R, bool),
) -> Result<R, String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    ensure_generation_locked(state, gen)?;
    let (result, changed) = with_app_data(state, f)?;
    if changed {
        crate::persist_vault_locked(state)?;
    }
    Ok(result)
}

pub(crate) fn unfollow_account_core(state: &AppState, hex: &str, gen: u64) -> Result<bool, String> {
    update_contacts_for_gen(state, gen, |d| {
        let mut changed = false;
        for c in d.contacts.iter_mut().filter(|c| c.account_hex == hex) {
            changed |= c.follow;
            c.follow = false;
        }
        (changed, changed)
    })
}

/// フォロー解除(連絡先には残し、DM はできる。タイムラインから外す)。
#[tauri::command(async)]
pub fn unfollow_account(
    account: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let hex = account.trim().to_ascii_lowercase();
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    if unfollow_account_core(&state, &hex, gen)? {
        // mutation が同じ世代で確定した場合だけ通知する。通知の送信側でも
        // 世代を照合するので、確定後の切り替えで余計なオンライン行動は出ない。
        notify_unfollow_in_background(&app, gen, &hex);
        extras::spawn_refresh_follows_if_published(&state, Some(&app));
    }
    Ok(())
}

fn notify_unfollow_in_background(app: &tauri::AppHandle, gen: u64, hex: &str) {
    if let Some(acc) = hex_to_account(hex) {
        let app = app.clone();
        crate::platform::spawn("kamelio-unfollow-notice", move || {
            use tauri::Manager;
            let state = app.state::<AppState>();
            let _ = send_unfollow_notice(&state, gen, &acc);
        });
    }
}

pub(crate) fn remove_contact_core(
    state: &AppState,
    hex: &str,
    gen: u64,
) -> Result<(bool, bool), String> {
    update_contacts_for_gen(state, gen, |d| {
        let was_following = d.contacts.iter().any(|c| c.account_hex == hex && c.follow);
        let before = d.contacts.len();
        d.contacts.retain(|c| c.account_hex != hex);
        let changed = d.contacts.len() != before;
        ((changed, was_following), changed)
    })
}

/// 連絡先を削除する(会話の履歴は残す。再び追加すれば続きが見える)。
#[tauri::command(async)]
pub fn remove_contact(
    account: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let hex = account.trim().to_ascii_lowercase();
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let (changed, was_following) = remove_contact_core(&state, &hex, gen)?;
    if changed && was_following {
        notify_unfollow_in_background(&app, gen, &hex);
        extras::spawn_refresh_follows_if_published(&state, Some(&app));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 通知
// ---------------------------------------------------------------------------

/// 通知一覧の変更世代を進める(通知の追加・更新・削除で呼ぶ)。
/// 値はプロセス内だけで、フロントへの変更通知とポーリングの検出に使う。
pub(crate) fn bump_notif_rev(d: &mut AppData) {
    d.notif_rev = d.notif_rev.wrapping_add(1);
}

pub(crate) fn push_notif(d: &mut AppData, n: Notif) {
    if d.notifications.iter().any(|x| x.id == n.id) {
        return;
    }
    d.notifications.push(n);
    if d.notifications.len() > MAX_NOTIFICATIONS {
        let drop = d.notifications.len() - MAX_NOTIFICATIONS;
        d.notifications.drain(..drop);
    }
    bump_notif_rev(d);
}

fn is_reaction_notif_kind(kind: &str) -> bool {
    matches!(kind, "like" | "repost" | "quote" | "reply" | "mention")
}

/// 反応通知の意味的な同一性(同じ相手の、同じ投稿への反応)。
/// いいね・リポストの相手投稿はキー連番を落とした同一性で比べる。
fn reaction_notif_key(n: &Notif) -> String {
    format!(
        "{}:{}:{}",
        n.kind,
        n.actor_hex,
        identity_of_post_key(&n.post_key)
    )
}

/// 通知の重複を整理する。1 件でも変化があれば true。
/// 旧形式 ID (`{kind}:{post_id}`) と新形式 ID の併存、およびいいね/リポストの
/// 解除→再反応などで増えた同じ相手・同じ投稿への通知を 1 件にまとめる。
/// 新形式 ID を優先し、時刻は最初に届いた通知のもの(=既読状態)を残す。
pub(crate) fn dedupe_notifications(items: &mut Vec<Notif>) -> bool {
    let before = items.len();
    let mut seen_ids: HashSet<String> = HashSet::new();
    items.retain(|n| seen_ids.insert(n.id.clone()));
    let mut changed = items.len() != before;
    if items.len() <= 1 {
        return changed;
    }
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, n) in items.iter().enumerate() {
        if is_reaction_notif_kind(&n.kind) {
            groups.entry(reaction_notif_key(n)).or_default().push(i);
        }
    }
    if groups.values().all(|g| g.len() <= 1) {
        return changed;
    }
    let mut keep = vec![true; items.len()];
    for idxs in groups.into_values().filter(|g| g.len() > 1) {
        // 新形式 ID (`kind:author.device.post_id`、ドット 2 個以上)を優先し、
        // 同形式なら先に届いたもの(リストの前)を残す。
        let chosen = *idxs
            .iter()
            .min_by_key(|&&i| {
                let n = &items[i];
                let new_format = n.id.matches('.').count() >= 2;
                (!new_format, i)
            })
            .unwrap_or(&idxs[0]);
        let first_at = idxs.iter().map(|&i| items[i].at).min().unwrap_or(items[chosen].at);
        items[chosen].at = first_at;
        for i in idxs {
            if i != chosen {
                keep[i] = false;
            }
        }
        changed = true;
    }
    let mut i = 0;
    items.retain(|_| {
        let k = keep[i];
        i += 1;
        k
    });
    changed
}

fn push_post_notif(d: &mut AppData, kind: &str, p: &CachedPost, n: Notif) {
    // 既存の重複(旧形式 ID の併存など)を先に整理しておく。
    if dedupe_notifications(&mut d.notifications) {
        bump_notif_rev(d);
    }
    if d.notifications.iter().any(|x| x.id == n.id) {
        return;
    }
    // 0.1.x 以前の旧形式 id ("{kind}:{post_id}") で既に同じ投稿・同じ著者からの通知があれば、
    // id だけ新形式へ移行して再通知・未読化を防ぐ(post_key と actor_hex の両一致を要求する)。
    let legacy_id = format!("{kind}:{}", p.id);
    let same_target = |x: &Notif| {
        identity_of_post_key(&x.post_key) == identity_of_post_key(&n.post_key)
    };
    if let Some(existing) = d
        .notifications
        .iter_mut()
        .find(|x| x.id == legacy_id && x.actor_hex == p.author_hex && same_target(x))
    {
        existing.id = n.id;
        bump_notif_rev(d);
        return;
    }
    // いいね・リポストは同じ相手の同じ投稿に対して 1 件だけ表示する
    // (解除してから反応し直しても通知を増やさない)。
    if matches!(kind, "like" | "repost") {
        let tid = identity_of_post_key(&n.post_key);
        if d.notifications.iter().any(|x| {
            x.kind == kind
                && x.actor_hex == p.author_hex
                && identity_of_post_key(&x.post_key) == tid
        }) {
            return;
        }
    }
    push_notif(d, n);
}

/// 新しく受理した投稿から、自分の投稿への反応を通知にする。
pub(crate) fn notify_from_posts(d: &mut AppData, self_hex: &str, posts: &[CachedPost]) {
    for p in posts {
        if p.author_hex == self_hex || d.blocked.contains(&p.author_hex) {
            continue;
        }
        // ミュート(アカウント・語句)した投稿は通知にしない。
        if extras::is_muted(d, p, self_hex) {
            continue;
        }
        let mine = |t: &str| t.split('.').next() == Some(self_hex);
        // 本文つきのリポストは引用。
        let quoted = !(p.body.trim().is_empty() && atts_of(&p.refs).is_empty());
        let mut about_me = false;
        for r in &p.refs {
            let (kind, target) = if let Some(t) = r.strip_prefix(REF_LIKE) {
                ("like", t)
            } else if let Some(t) = r.strip_prefix(REF_REPLY) {
                ("reply", t)
            } else if let Some(t) = r.strip_prefix(REF_REPOST) {
                (if quoted { "quote" } else { "repost" }, t)
            } else {
                continue;
            };
            if !mine(target) {
                continue;
            }
            about_me = true;
            let post_key = if kind == "reply" || kind == "quote" {
                cached_key(p)
            } else {
                target.to_string()
            };
            push_post_notif(
                d,
                kind,
                p,
                Notif {
                    // post_id は投稿者が自由に選べるので、著者・端末ごとに分けて
                    // 他人の通知を潰せないようにする。
                    id: format!("{kind}:{}.{}.{}", p.author_hex, p.device_hex, p.id),
                    kind: kind.to_string(),
                    actor_hex: p.author_hex.clone(),
                    post_key,
                    // いいね・リポストは反応の投稿本文を通知に載せない(第三者が
                    // 任意の本文を付けた反応投稿で、通知・OS 通知へ本文を出させない)。
                    text: if matches!(kind, "like" | "repost") {
                        String::new()
                    } else {
                        p.body.chars().take(140).collect()
                    },
                    // 届いた時刻(未読の判定に使う。投稿時刻だと、遅れて届いた反応が既読扱いになる)。
                    at: now(),
                    // 出来事の時刻(署名済み)。初回同期や復元で過去の反応がまとめて
                    // 届いても、OS 通知は新しいものだけに絞れるようにする。
                    event_at: p.created_at,
                },
            );
        }
        // メンション(自分の投稿への返信・引用でもあれば、そちらの通知だけにする)。
        if !about_me && mentions_of(&p.refs).iter().any(|m| m == self_hex) {
            push_post_notif(
                d,
                "mention",
                p,
                Notif {
                    id: format!("mention:{}.{}.{}", p.author_hex, p.device_hex, p.id),
                    kind: "mention".into(),
                    actor_hex: p.author_hex.clone(),
                    post_key: cached_key(p),
                    text: p.body.chars().take(140).collect(),
                    at: now(),
                    event_at: p.created_at,
                },
            );
        }
    }
}

/// 通知を表示・数えるか(ブロック・ミュートしたアカウント、ミュートした語句を含むものは出さない。
/// 通知を作った後にミュートした場合も、一覧とバッジで同じ結果になるようにする)。
pub(crate) fn notif_visible(d: &AppData, n: &Notif) -> bool {
    if d.blocked.contains(&n.actor_hex) || d.muted_accounts.contains(&n.actor_hex) {
        return false;
    }
    if !n.post_key.is_empty() {
        // 通知の元になった投稿がミュートしたスレッドに属するか。祖先まで遡って
        // 判定する(ミュートはスレッド全体に効く)。対象の投稿が手元に無いときは
        // キーの直接一致だけで判断する(ベストエフォート)。
        if crate::engine::extras::muted_thread_contains(d, &n.post_key) {
            return false;
        }
        let id = identity_of_post_key(&n.post_key);
        let post = d
            .timeline
            .iter()
            .chain(d.inbound.iter())
            .find(|q| cached_identity(q) == id);
        if post.is_some_and(|p| crate::engine::extras::is_thread_muted(d, p)) {
            return false;
        }
    }
    // 語句で隠すのは投稿の本文を持つ通知だけ(グループ名などの補足は対象外)。
    if !matches!(n.kind.as_str(), "reply" | "quote" | "mention") || d.muted_words.is_empty() {
        return true;
    }
    let text = n.text.to_lowercase();
    !d.muted_words
        .iter()
        .any(|w| text.contains(&w.to_lowercase()))
}

/// 通知に保存してある投稿本文の抜粋を、表示時点のモデレーション判定に通して返す。
/// 返信・引用・メンションの抜粋は通知を作った時点の写しなので、後から対象の投稿が
/// Hidden/Fold になってもそのまま残る。表示・OS 通知へ出す直前に必ずこの関数を通し、
/// 折りたたまれる投稿の本文は出さない。判定材料(投稿本体)が手元に無いときも、
/// 安全側に抜粋を出さない。
pub(crate) fn moderated_notif_text(
    d: &AppData,
    foreign: &std::collections::VecDeque<CachedPost>,
    n: &Notif,
) -> String {
    if !matches!(n.kind.as_str(), "reply" | "quote" | "mention") || n.text.is_empty() {
        return n.text.clone();
    }
    let Some(post) = find_cached(d, foreign, &n.post_key) else {
        return String::new();
    };
    match crate::engine::moderation::decision_for_post(d, &post) {
        kamelio_client::moderation::ModerationDecision::Show => n.text.clone(),
        _ => String::new(),
    }
}

/// 通知から開く投稿の抜粋(いいね・リポスト通知で「どの投稿だったか」を出すため)。
fn notification_post_preview(
    d: &AppData,
    foreign: &std::collections::VecDeque<CachedPost>,
    key: &str,
) -> String {
    let Some(p) = find_cached(d, foreign, key) else {
        return String::new();
    };
    let body = p.body.trim();
    if !body.is_empty() {
        return body.chars().take(140).collect();
    }
    if !atts_of(&p.refs).is_empty() {
        return "画像の投稿".to_string();
    }
    if p.poll.is_some() {
        return "投票の投稿".to_string();
    }
    String::new()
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
    /// いいね・リポスト通知の対象投稿の抜粋(手元のキャッシュにある場合)。
    pub post_preview: String,
    pub at: u64,
    pub unread: bool,
}

#[tauri::command(async)]
pub fn list_notifications(state: tauri::State<AppState>) -> Result<Vec<NotifInfo>, String> {
    list_notifications_core(&state)
}

pub(crate) fn list_notifications_core(state: &AppState) -> Result<Vec<NotifInfo>, String> {
    let self_hex = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let foreign = state.foreign_posts.lock().map_err(|_| "lock poisoned")?;
    let mut out: Vec<NotifInfo> = d
        .notifications
        .iter()
        .filter(|n| notif_visible(&d, n))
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
            let post_preview = if matches!(n.kind.as_str(), "like" | "repost") {
                notification_post_preview(&d, &foreign, &n.post_key)
            } else {
                String::new()
            };
            NotifInfo {
                id: n.id.clone(),
                kind: n.kind.clone(),
                actor: n.actor_hex.clone(),
                actor_name: name,
                actor_avatar: avatar,
                post_key: n.post_key.clone(),
                text: moderated_notif_text(&d, &foreign, n),
                post_preview,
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
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        if !d.notifications.iter().any(|n| n.at > d.notif_seen_at) {
            return Ok(((), false));
        }
        let latest = d
            .notifications
            .iter()
            .map(|n| n.at)
            .max()
            .unwrap_or(0)
            .max(now());
        let changed = latest > d.notif_seen_at;
        d.notif_seen_at = latest;
        Ok(((), changed))
    })
}

#[derive(Serialize)]
pub struct Badges {
    pub notifications: usize,
    /// 未読のある DM・グループ会話の数。
    pub dm: usize,
    pub groups: usize,
    /// ウィンドウタイトル・バッジ合計用の重複を除いた未読数。
    /// `notifications` は DM・グループ発言の通知も含むため、それらを除いて
    /// 会話の未読数(`dm` / `groups`)と足し直した値。
    pub total: usize,
}

fn count_badges(
    d: &AppData,
    self_hex: &str,
    group_ids: &[String],
) -> (usize, usize, usize, usize) {
    let unread: Vec<&Notif> = d
        .notifications
        .iter()
        .filter(|n| n.at > d.notif_seen_at && notif_visible(d, n))
        .collect();
    let notifications = unread.len();
    let non_message = unread
        .iter()
        .filter(|n| !matches!(n.kind.as_str(), "dm" | "group_message"))
        .count();
    let dm = unread_dm_count(d);
    let groups = group_ids
        .iter()
        .filter(|g| !d.pending_group_invites.iter().any(|p| p.group_hex == **g))
        .filter(|g| group_has_unread(d, g, self_hex))
        .count();
    (notifications, dm, groups, non_message + dm + groups)
}

#[tauri::command]
pub fn get_badges(state: tauri::State<AppState>) -> Badges {
    let ids: Result<(String, Vec<String>), String> = with_client(&state, |c| {
        Ok((
            hex_encode(&c.account().account_id()),
            c.group_ids()
                .iter()
                .map(|g| hex_encode(g))
                .collect::<Vec<_>>(),
        ))
    });
    let (self_hex, group_ids) = ids.unwrap_or_default();
    let (notifications, dm, groups, total) = state
        .app_data
        .lock()
        .map(|d| count_badges(&d, &self_hex, &group_ids))
        .unwrap_or((0, 0, 0, 0));
    Badges {
        notifications,
        dm,
        groups,
        total,
    }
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
    pub followers: usize,
    pub header: String,
    pub pinned: String,
    pub published: bool,
    pub device_revoked: bool,
}

#[tauri::command(async)]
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
        followers: d
            .followers
            .iter()
            .filter(|f| !d.blocked.contains(&f.account_hex))
            .count(),
        header: d.profile_header.clone(),
        pinned: d.pinned_post.clone(),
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
    preserve_bio: Option<bool>,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let avatar = match avatar.map(|a| a.trim().to_string()) {
        None => None,
        Some(a) if a.is_empty() => Some(String::new()),
        Some(a) if media::is_image_ref(&a) => Some(a),
        Some(_) => return Err("bad attachment".into()),
    };
    publish_identity_with(
        &state,
        Some(ProfileInput {
            name: display_name,
            bio: if preserve_bio.unwrap_or(false) {
                None
            } else {
                Some(bio)
            },
            avatar,
        }),
        Some(&app),
    )?;
    extras::publish_profile_ext_if_set(&state, Some(&app));
    Ok(())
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
    let mut seen: HashSet<(&str, &str, &str)> = HashSet::new();
    let mut posts: Vec<PostInfo> = d
        .timeline
        .iter()
        .chain(d.inbound.iter())
        .filter(|p| !d.blocked.contains(&p.author_hex))
        .filter(|p| seen.insert((p.author_hex.as_str(), p.device_hex.as_str(), p.id.as_str())))
        .filter(|p| displayable(p, &agg) && !extras::is_muted(&d, p, &self_hex))
        .filter(|p| {
            p.body.to_lowercase().contains(&q)
                || id_match(&p.author_hex)
                || identity_of(&d, &p.author_hex, &self_hex)
                    .0
                    .to_lowercase()
                    .contains(&q)
        })
        .filter_map(|p| crate::engine::moderation::visible_post_info(&d, p, &self_hex, &agg))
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
    /// このページの候補のうち、購読中 ModList などのモデレーションで
    /// 表示から外した件数(ミュート・返信フィルタは含めない)。
    pub moderation_omitted: usize,
}

/// 投稿を「みんなの投稿」に載せるか(いいね・リポストとその取り消しは載せない)。
pub(crate) fn listed_visibility(d: &AppData, _body: &str, refs: &[String]) -> &'static str {
    // いいね・取り消し・削除は載せない。リポストは通常の投稿と同じ規則で載せる
    // (リポストした人が掲載を選んでいれば載る。2026-12-11 利用者の判断 — 以前は
    // 本文の無いリポストも載せなかったが、みんなの投稿で見つけられる方が期待に合う)。
    let reaction = refs.iter().any(|r| {
        [REF_LIKE, REF_UNLIKE, REF_UNREPOST, REF_DELETE, REF_VOTE]
            .iter()
            .any(|p| r.starts_with(p))
    });
    if d.list_publicly && !reaction {
        kamelio_delivery::recent::LISTED_VISIBILITY
    } else {
        "public"
    }
}

/// 続きの位置 `<投稿時刻>.<キー>`。複数ノードの一覧を統合した順序の位置なので
/// ノードには依存しない。旧形式 `<時刻>.<キー>@<ノード>` も受理する(ノード指定は無視する)。
fn parse_recent_cursor(s: &str) -> Option<(u64, Vec<u8>)> {
    let pos = s.split_once('@').map(|(p, _)| p).unwrap_or(s);
    let (t, k) = pos.split_once('.')?;
    let key = hex_decode(k)?;
    (key.len() == 56).then_some(())?;
    Some((t.parse().ok()?, key))
}

#[tauri::command(async)]
pub fn fetch_public_timeline(
    app: tauri::AppHandle,
    before: Option<String>,
    state: tauri::State<AppState>,
) -> Result<PublicPage, String> {
    let gen = current_session_gen(&state);
    let out = public_timeline_core(&state, before);
    // 「みんなの投稿」の最新ページで反応通知が増えたらフロントへ即座に知らせる。
    emit_notif_change(&app, &state, gen);
    out
}

pub(crate) fn public_timeline_core(
    state: &AppState,
    before: Option<String>,
) -> Result<PublicPage, String> {
    recent_page_core(state, before, None)
}

/// 「みんなの投稿」の検索(ハッシュタグ・語句。ノードが本文で絞り込む)。
#[tauri::command(async)]
pub fn search_public(
    query: String,
    before: Option<String>,
    state: tauri::State<AppState>,
) -> Result<PublicPage, String> {
    search_public_core(&state, &query, before)
}

pub(crate) fn search_public_core(
    state: &AppState,
    query: &str,
    before: Option<String>,
) -> Result<PublicPage, String> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(PublicPage {
            posts: Vec::new(),
            next: None,
            supported: true,
            moderation_omitted: 0,
        });
    }
    if q.chars().count() > kamelio_delivery::recent::MAX_QUERY_CHARS {
        return Err("検索語が長すぎます".into());
    }
    let page = recent_page_core(state, before, Some(q))?;
    // ノードは本文の一部で絞るだけなので、手元でも確かめる。
    let ql = q.to_lowercase();
    Ok(PublicPage {
        posts: page
            .posts
            .into_iter()
            .filter(|p| p.body.to_lowercase().contains(&ql))
            .collect(),
        ..page
    })
}

fn recent_page_core(
    state: &AppState,
    before: Option<String>,
    query: Option<&str>,
) -> Result<PublicPage, String> {
    let before = match before.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => Some(parse_recent_cursor(b).ok_or("bad cursor")?),
        None => None,
    };
    let scope = ViewerScope::capture(state)?;
    let self_hex = scope.viewer_hex.as_str();
    let own = own_node_addrs(state);
    let (mut nodes, blocked) = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        (effective_nodes(&d, &own), d.blocked.clone())
    };
    // 公開タイムラインは手動ノード → 公式シード(設定順) → 発見ノードの順に試す。
    // 実効ノードの並びは健康な順なので、速いだけの新しいシード(過去分が少ない)が
    // 先頭に来て、1 ページ目だけでは差が出ないが 2 ページ目以降で毎回全ノードに
    // 当たる羽目になる。公式シードを先に置いて、通常は 1 台で済ませる。
    let (manual, seed_order) = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        (d.nodes.clone(), super::seed_addrs())
    };
    nodes.sort_by_key(|a| {
        if let Some(i) = manual.iter().position(|x| x == a) {
            (0usize, i)
        } else if let Some(i) = seed_order.iter().position(|x| x == a) {
            (1usize, i)
        } else {
            (2usize, 0)
        }
    });
    let route = scope.route;
    let mut conns = NodeConns::new(state, &nodes, route);
    // 実効ノードが複数あるので、各ノードの一覧を統合する(同じキーは重複排除し、
    // 新しい順に並べる)。ただし Web は単一 Worker の同期通信で 1 リクエストごとに
    // 待ちが入るため、最初に答えたノードが 1 ページ分(50 件)返したら残りは問い合わせない。
    // 短い・空のノード(新しいノードや手動追加した空ノード)のときだけ他ノードを足して
    // 埋める。続きの位置は時刻とキーだけの共通カーソルにする。
    // 答えはしたが要求を知らない(古い版の)ノードと、つながらなかったノードは区別する。
    let mut merged: HashMap<Vec<u8>, u64> = HashMap::new();
    let mut responded = false;
    let mut unsupported = false;
    let mut used_nodes: Vec<String> = Vec::new();
    let mut attempts = 0usize;
    for (i, node) in nodes.iter().enumerate() {
        // 死んでいる発見ノードを次々に待って Web の単一 Worker を塞がない。
        if attempts >= 4 {
            break;
        }
        let Some(c) = conns.get(i) else { continue };
        attempts += 1;
        let r = match query {
            Some(q) => c.search_recent(q, before.clone()),
            None => c.list_recent(before.clone()),
        };
        match r {
            Ok(list) => {
                responded = true;
                if !list.is_empty() {
                    used_nodes.push(node.clone());
                }
                let full_page = list.len() >= kamelio_delivery::recent::RECENT_PAGE;
                for (k, t) in list {
                    // ノードの応答は信用しない(形の合わないキーは捨てる)。
                    if k.len() != 56 {
                        continue;
                    }
                    merged.entry(k).and_modify(|cur| *cur = (*cur).max(t)).or_insert(t);
                }
                if full_page {
                    break;
                }
            }
            Err(kamelio_net::client::NetError::NodeError(_)) => unsupported = true,
            Err(e) => conns.mark_error(i, Some(&e)),
        }
    }
    if !responded {
        if unsupported {
            return Ok(PublicPage {
                posts: Vec::new(),
                next: None,
                supported: false,
                moderation_omitted: 0,
            });
        }
        return Err("ノードに接続できませんでした".into());
    }
    // 以降の取得(端末リスト・投稿本体・プロフィール)も、実際に一覧を返した
    // ノードだけに絞る。全ノードに当たると Web では応答が数秒単位で詰まる。
    let mut conns = NodeConns::new(state, &used_nodes, route);
    let mut keys: Vec<(Vec<u8>, u64)> = merged.into_iter().collect();
    // ノードの索引と同じ順序(投稿時刻の降順、同時刻はキーの降順)に揃える。
    keys.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    keys.truncate(kamelio_delivery::recent::RECENT_PAGE);
    let next = (keys.len() >= kamelio_delivery::recent::RECENT_PAGE)
        .then(|| keys.last().map(|(k, t)| format!("{t}.{}", hex_encode(k))))
        .flatten();
    const LISTED_POST_CACHE_CAP: usize = 512;
    static LISTED_POST_CACHE_SEQ: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(1);
    let mut posts: Vec<CachedPost> = Vec::new();
    let t_now = now();
    // すでにこのセッション内で署名検証済み(LISTED_VISIBILITY)の投稿は再取得・再検証しない。
    // (端末リストの有効期限・引退端末の連番制限だけは毎回照合する)
    let cached_listed: HashMap<[u8; 56], CachedPost> = state
        .listed_post_cache
        .lock()
        .map(|cache| {
            keys.iter()
                .filter_map(|(k, _)| {
                    let arr: [u8; 56] = k.as_slice().try_into().ok()?;
                    cache.get(&arr).map(|(_, p)| (arr, p.clone()))
                })
                .collect()
        })
        .unwrap_or_default();
    // 未キャッシュの投稿オブジェクトだけをまとめて取る(1 件ずつではページの件数だけ往復が増える)。
    // 検証は取ってからローカルで行うので、まとめ取りでも担保は変わらない。
    let post_keys: Vec<Vec<u8>> = keys
        .iter()
        .filter(|(k, _)| {
            k.len() == 56
                && !blocked.contains(&hex_encode(&k[..32]))
                && !cached_listed.contains_key(k.as_slice())
        })
        .map(|(k, _)| k.clone())
        .collect();
    // 投稿者の端末リストもまとめて取る(以前は著者ごとに 2 往復ずつ直列に取っていた)。
    let author_hexes: Vec<String> = {
        let mut seen = HashSet::new();
        keys.iter()
            .filter_map(|(k, _)| {
                if k.len() != 56 {
                    return None;
                }
                let author_hex = hex_encode(&k[..32]);
                (!blocked.contains(&author_hex) && seen.insert(author_hex.clone())).then_some(author_hex)
            })
            .collect()
    };
    let prefetched_lists = super::timeline::prefetch_device_lists_batch(
        state,
        &mut conns,
        &author_hexes,
        t_now,
        scope.gen,
    );
    let (raw, incomplete) = if post_keys.is_empty() {
        (HashMap::new(), false)
    } else {
        conns.fetch_posts_raw_batch(&post_keys)
    };
    let mut newly_verified: Vec<([u8; 56], CachedPost)> = Vec::new();
    for (key, _) in &keys {
        let Ok(key_arr) = <[u8; 56]>::try_from(key.as_slice()) else {
            continue;
        };
        let mut author = [0u8; 32];
        author.copy_from_slice(&key_arr[0..32]);
        let mut device = [0u8; 16];
        device.copy_from_slice(&key_arr[32..48]);
        let mut seq = [0u8; 8];
        seq.copy_from_slice(&key_arr[48..]);
        let seq = u64::from_be_bytes(seq);
        let author_hex = hex_encode(&author);
        if blocked.contains(&author_hex) {
            continue;
        }
        let Some(list) = prefetched_lists
            .get(&author_hex)
            .filter(|l| t_now < l.expires_at)
            .cloned()
        else {
            continue;
        };
        // キャッシュ済みの端末リストがこの端末を知らない場合(短期キャッシュの間に
        // 端末が追加された)だけ、その著者を個別に取り直す。
        let list = if list.devices.iter().any(|d| d.device_id == device)
            || list.retired_devices.iter().any(|r| r.device_id == device)
        {
            list
        } else {
            match device_vk_for(state, &mut conns, &author, Some(&device)) {
                Some(l) if t_now < l.expires_at => l,
                _ => continue,
            }
        };
        let (vk_bytes, max_seq) = if let Some(entry) = list.devices.iter().find(|d| d.device_id == device) {
            (&entry.verify_key, None)
        } else if let Some(r) = list.retired_devices.iter().find(|r| r.device_id == device) {
            (&r.verify_key, Some(r.max_sequence_exclusive))
        } else {
            continue;
        };
        let p = if let Some(cached) = cached_listed.get(&key_arr) {
            if max_seq.is_some_and(|m| cached.device_sequence >= m) {
                continue;
            }
            cached.clone()
        } else {
            let Ok(vk) = HybridVerifyingKey::from_bytes(vk_bytes) else {
                continue;
            };
            // 投稿者自身が掲載を選んだものだけを表示する(ノードが他の投稿を混ぜても出さない)。
            // 引退済み端末は解除前の許可連番未満のみ表示する。
            let check = |b: &[u8]| -> Option<SignedObject<PublicPost>> {
                let obj = SignedObject::<PublicPost>::decode_envelope(b).ok()?;
                obj.verify(&vk).ok()?;
                (obj.payload.author_id == author
                    && obj.payload.device_id == device
                    && obj.payload.visibility == kamelio_delivery::recent::LISTED_VISIBILITY
                    && max_seq.is_none_or(|m| obj.payload.device_sequence < m))
                    .then_some(obj)
            };
            // まとめ取りした候補を順に検証する。全部検証に落ちた(どこかのノードに
            // ごみを置かれている)ときだけ、従来の 1 件ずつの経路で他のノードも当たる。
            let mut obj = raw
                .get(key)
                .and_then(|cands| cands.iter().find_map(|b| check(b)));
            // 候補が全部ごみだったときに加え、まとめ取りが incomplete(ノードの途切れ・
            // バジェット省略)でそもそも候補が無かったときも、従来の経路で確かめる
            // (このページに限られるので往復は有界)。
            if obj.is_none() && (raw.contains_key(key) || incomplete) {
                obj = conns.fetch_post(key, &check).ok().flatten();
            }
            let Some(obj) = obj else {
                continue;
            };
            if !key_matches(seq, &obj.payload) {
                continue;
            }
            let p = to_cached(seq, &obj.payload);
            newly_verified.push((key_arr, p.clone()));
            p
        };
        if !is_reaction_only(&p)
            && !posts
                .iter()
                .any(|x| x.id == p.id && x.author_hex == p.author_hex && x.device_hex == p.device_hex)
        {
            posts.push(p);
        }
    }
    if !newly_verified.is_empty() {
        if let Ok(mut cache) = state.listed_post_cache.lock() {
            // ロック・アカウント切替と競合して前セッションの投稿を残さないよう、ロック内で再確認する。
            if scope.is_current(state) {
                for (k, p) in newly_verified {
                    if cache.len() >= LISTED_POST_CACHE_CAP && !cache.contains_key(&k) {
                        // 著者由来の時刻(v.at)ではなく単調増加する挿入順で追い出す(未来時刻による占拠を防ぐ)。
                        if let Some(oldest) =
                            cache.iter().min_by_key(|(_, (seq, _))| *seq).map(|(ok, _)| *ok)
                        {
                            cache.remove(&oldest);
                        }
                    }
                    let seq =
                        LISTED_POST_CACHE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    cache.insert(k, (seq, p));
                }
            }
        }
    }
    // 連絡先でない投稿者、または表示名・アイコンが未取得の連絡先のプロフィール(ルート鍵で検証・バッチ取得)。
    let contacts_with_name: HashSet<String> = state
        .app_data
        .lock()
        .map(|d| {
            d.contacts
                .iter()
                .filter(|c| !c.display_name.is_empty() && !c.avatar.is_empty())
                .map(|c| c.account_hex.clone())
                .collect()
        })
        .unwrap_or_default();
    let mut lookup_targets: Vec<(String, AccountId)> = Vec::new();
    let mut looked: HashSet<String> = HashSet::new();
    for p in &posts {
        if lookup_targets.len() >= MAX_NAME_LOOKUPS {
            break;
        }
        if p.author_hex == self_hex
            || contacts_with_name.contains(&p.author_hex)
            || !extras::needs_name_lookup(self_hex, &p.author_hex)
            || !looked.insert(p.author_hex.clone())
        {
            continue;
        }
        if let Some(acc) = hex_to_account(&p.author_hex) {
            lookup_targets.push((p.author_hex.clone(), acc));
        }
    }
    if !lookup_targets.is_empty() {
        let accounts: Vec<AccountId> = lookup_targets.iter().map(|(_, a)| *a).collect();
        let roots = super::timeline::fetch_root_keys_batch(state, &mut conns, &accounts);
        let profile_keys: Vec<Vec<u8>> = accounts.iter().map(|a| a.to_vec()).collect();
        let (profiles, profiles_incomplete) = conns.fetch_objects_verified(
            kamelio_net::protocol::objkind::PROFILE,
            &profile_keys,
            &|key, bytes| {
                let account = <[u8; 32]>::try_from(key).ok()?;
                let root_vk = roots.get(&account)?;
                let signed: SignedObject<kamelio_core::objects::Profile> =
                    SignedObject::decode_envelope(bytes).ok()?;
                signed.verify(root_vk).ok()?;
                if signed.payload.account != account {
                    return None;
                }
                Some(signed.payload)
            },
        );
        for (author_hex, account) in lookup_targets {
            match profiles.get(account.as_slice()) {
                Some(p) => {
                    let name: String = p.display_name.chars().take(MAX_PROFILE_CHARS).collect();
                    let avatar = p
                        .avatar_ref
                        .clone()
                        .filter(|r| media::is_image_ref(r))
                        .unwrap_or_default();
                    remember_display_for_viewer(state, &scope, &author_hex, &name, &avatar);
                }
                // 一時障害や予算省略(profiles_incomplete)、またはルート鍵未取得時は空名を負キャッシュしない。
                None if !profiles_incomplete && roots.contains_key(&account) => {
                    remember_display_for_viewer(state, &scope, &author_hex, "", "");
                }
                None => {}
            }
        }
    }
    // ネットワーク待ちの間に世代が変わっていたら結果を捨てる。書くときは世代確認・
    // キャッシュ投入・通知・Vault 永続化を同じ critical section で行う。
    // 通知は最新ページ(`before` なし・検索でない)だけ。過去ページの閲覧で古い反応が
    // 新しい通知として出ないようにする。
    record_public_page_results(state, &scope, &posts, before.is_none() && query.is_none())?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let agg = aggregate(&d, self_hex);
    let mut out: Vec<PostInfo> = posts
        .iter()
        .filter(|p| displayable(p, &agg) && !extras::is_muted(&d, p, self_hex))
        .filter_map(|p| crate::engine::moderation::visible_post_info(&d, p, self_hex, &agg))
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.at));
    let moderation_omitted = posts
        .iter()
        .filter(|p| displayable(p, &agg) && !extras::is_muted(&d, p, self_hex))
        .count()
        .saturating_sub(out.len());
    Ok(PublicPage {
        posts: out,
        next,
        supported: true,
        moderation_omitted,
    })
}

#[derive(Serialize)]
pub struct ReactionCount {
    pub key: String,
    pub likes: u64,
    pub reposts: u64,
    pub replies: u64,
}

/// 投稿への反応の数をノードに問い合わせる(ノードが署名を確かめた反応から数えたもの。
/// フォローしていない人の反応も入る)。最初に答えたノードの数を返す。古いノードは空。
#[tauri::command(async)]
pub fn reaction_counts(
    keys: Vec<String>,
    state: tauri::State<AppState>,
) -> Result<Vec<ReactionCount>, String> {
    reaction_counts_core(&state, &keys)
}

pub(crate) fn reaction_counts_core(
    state: &AppState,
    keys: &[String],
) -> Result<Vec<ReactionCount>, String> {
    let mut wanted: Vec<(String, Vec<u8>)> = Vec::new();
    for k in keys
        .iter()
        .take(kamelio_delivery::reactions::MAX_QUERY_KEYS)
    {
        let k = k.trim().to_ascii_lowercase();
        if let Some(pk) = parse_post_key(&k) {
            if !wanted.iter().any(|(x, _)| *x == k) {
                wanted.push((
                    k,
                    kamelio_client::social::post_key(&pk.author, &pk.device, pk.key_seq),
                ));
            }
        }
    }
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let own = own_node_addrs(state);
    let (nodes, route) = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| (effective_nodes(&d, &own), NetRoute::from_data(&d)))?;
    // 直通のノードがあればそちらだけに聞く(数のために Tor の接続を待たせない)。
    // Tor 接続のみの構成では Tor 経由で聞く(空のままにしない)。
    let direct: Vec<String> = nodes
        .iter()
        .filter(|a| !routes_via_tor(route, a))
        .cloned()
        .collect();
    let lookup = if direct.is_empty() { nodes } else { direct };
    let node_keys: Vec<Vec<u8>> = wanted.iter().map(|(_, k)| k.clone()).collect();
    let mut conns = NodeConns::new(state, &lookup, route);
    for i in 0..lookup.len() {
        let Some(c) = conns.get(i) else { continue };
        match c.reaction_counts(&node_keys) {
            Ok(got) => {
                return Ok(wanted
                    .iter()
                    .filter_map(|(key, nk)| {
                        let v = got.iter().find(|(k, _)| k == nk)?.1;
                        let (likes, reposts, replies) = kamelio_delivery::reactions::unpack(v);
                        Some(ReactionCount {
                            key: key.clone(),
                            likes,
                            reposts,
                            replies,
                        })
                    })
                    .collect());
            }
            Err(kamelio_net::client::NetError::NodeError(_)) => continue,
            Err(e) => conns.mark_error(i, Some(&e)),
        }
    }
    Ok(Vec::new())
}

#[tauri::command]
pub fn get_list_publicly(state: tauri::State<AppState>) -> bool {
    state
        .app_data
        .lock()
        .map(|d| d.list_publicly)
        .unwrap_or(true)
}

/// 「みんなの投稿」への掲載を切り替える(これからの投稿に効く。公開済みの投稿は変わらない)。
#[tauri::command(async)]
pub fn set_list_publicly(enabled: bool, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        d.list_publicly = enabled;
        Ok(((), true))
    })
}

/// 「みんな」で返信を省くか(手元の表示設定。投稿の公開範囲ではない)。
#[tauri::command]
pub fn get_public_hide_replies(state: tauri::State<AppState>) -> bool {
    state
        .app_data
        .lock()
        .map(|d| d.public_hide_replies)
        .unwrap_or(false)
}

/// 「みんな」で返信を省く設定を切り替える。
#[tauri::command(async)]
pub fn set_public_hide_replies(enabled: bool, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        d.public_hide_replies = enabled;
        Ok(((), true))
    })
}

/// 連絡先でない相手からの DM を受け付けるか。
#[tauri::command(async)]
pub fn get_dm_open(state: tauri::State<AppState>) -> bool {
    state.app_data.lock().map(|d| d.dm_open).unwrap_or(true)
}

/// 連絡先でない相手からの DM の受け付けを切り替える(これから届くものに効く)。
#[tauri::command(async)]
pub fn set_dm_open(enabled: bool, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        d.dm_open = enabled;
        Ok(((), true))
    })
}

/// 既読水位を送るか。
#[tauri::command(async)]
pub fn get_read_receipts(state: tauri::State<AppState>) -> bool {
    state
        .app_data
        .lock()
        .map(|d| d.read_receipts)
        .unwrap_or(true)
}

/// 既読水位を送るかを切り替える(受信水位の記録は続ける)。
#[tauri::command(async)]
pub fn set_read_receipts(enabled: bool, state: tauri::State<AppState>) -> Result<(), String> {
    set_read_receipts_core(&state, enabled)
}

pub(crate) fn set_read_receipts_core(state: &AppState, enabled: bool) -> Result<(), String> {
    let scope = ViewerScope::capture(state)?;
    // 設定変更・その viewer の pending 破棄・Vault 永続化を同じ critical section に入れる。
    // off→on を poll 間隔内に切り替えても、off 時点以前の活動が後で送られない。
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if !scope.is_current(state) {
        return Err(ACCOUNT_SWITCHED.into());
    }
    with_app_data(state, |d| d.read_receipts = enabled)?;
    if !enabled {
        clear_pending_reads_for_viewer(&scope.viewer_hex);
    }
    crate::persist_vault_locked(state)
}

/// OS レベルの通知を出すか。
#[tauri::command(async)]
pub fn get_notify_os(state: tauri::State<AppState>) -> bool {
    state.app_data.lock().map(|d| d.notify_os).unwrap_or(true)
}

/// OS レベルの通知を出すかを切り替える。
#[tauri::command(async)]
pub fn set_notify_os(enabled: bool, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        d.notify_os = enabled;
        Ok(((), true))
    })
}

/// OS 通知に本文の抜粋を出すか。
#[tauri::command(async)]
pub fn get_notify_body(state: tauri::State<AppState>) -> bool {
    state.app_data.lock().map(|d| d.notify_body).unwrap_or(true)
}

/// OS 通知に本文の抜粋を出すかを切り替える。
#[tauri::command(async)]
pub fn set_notify_body(enabled: bool, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        d.notify_body = enabled;
        Ok(((), true))
    })
}

/// 自動ロックまでの分数(0=ロックしない)。
#[tauri::command(async)]
pub fn get_lock_mins(state: tauri::State<AppState>) -> u64 {
    state.app_data.lock().map(|d| d.lock_mins).unwrap_or(0)
}

/// 自動ロックまでの分数を変える(操作がない時間が設定時間続くとロック)。
#[tauri::command(async)]
pub fn set_lock_mins(mins: u64, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        d.lock_mins = mins.min(43200);
        Ok(((), true))
    })
}

/// 閉じるボタンで隠した時点で即ロックするか。
#[tauri::command(async)]
pub fn get_lock_on_close(state: tauri::State<AppState>) -> bool {
    state
        .app_data
        .lock()
        .map(|d| d.lock_on_close)
        .unwrap_or(false)
}

/// 閉じるボタンで隠した時点で即ロックするかを変える。
#[tauri::command(async)]
pub fn set_lock_on_close(on: bool, state: tauri::State<AppState>) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        d.lock_on_close = on;
        Ok(((), true))
    })
}

#[cfg(all(test, not(kamelio_web)))]
mod tests {
    use super::*;

    #[test]
    fn claim_backoff_is_short_and_capped() {
        assert_eq!(claim_backoff_secs(0), 15);
        assert_eq!(claim_backoff_secs(1), 15);
        assert_eq!(claim_backoff_secs(2), 30);
        assert_eq!(claim_backoff_secs(3), 60);
        assert_eq!(claim_backoff_secs(4), 120);
        assert_eq!(claim_backoff_secs(5), 300);
        assert_eq!(claim_backoff_secs(50), 300);
    }

    #[test]
    fn forced_claim_retry_skips_backoff_only_after_min_interval() {
        let r = ClaimRetry {
            attempts: 1,
            next: 100,
            last: 90,
        };
        // 通常は次回時刻まで待つ。
        assert!(!claim_retry_due(Some(&r), 50, false, 5));
        assert!(claim_retry_due(Some(&r), 100, false, 5));
        // 強制再試行でも最後の試行から最短間隔が経つまでは叩かない。
        assert!(!claim_retry_due(Some(&r), 94, true, 5));
        assert!(claim_retry_due(Some(&r), 95, true, 5));
        // 未試行は常に対象。
        assert!(claim_retry_due(None, 0, false, 5));
        assert!(claim_retry_due(None, 0, true, 5));
    }

    #[test]
    fn claim_retry_transient_does_not_consume_attempts() {
        // 初回の通信不可: 回数は 0 のまま、再試行時刻だけ入る。
        let first = next_claim_retry(None, 1000, true).expect("transient stays pending");
        assert_eq!(first.attempts, 0);
        assert_eq!(first.last, 1000);
        assert_eq!(first.next, 1000 + transient_retry_secs());
        // 通信できるようになったが未検証: 確かめられなかった回数を 1 数える。
        let definite = next_claim_retry(Some(&first), 1010, false).expect("still pending");
        assert_eq!(definite.attempts, 1);
        // 通信不可を挟んでも回数は増えず、通信不可だけでは上限に達しない。
        let mut cur = Some(definite);
        for _ in 0..(CLAIM_MAX_ATTEMPTS + 3) {
            let t = next_claim_retry(cur.as_ref(), 2000, true).expect("transient never drops");
            assert_eq!(t.attempts, 1);
            cur = Some(t);
        }
        // 確かめられない状態が続くと上限で外れる。
        let mut c = None;
        for _ in 0..(CLAIM_MAX_ATTEMPTS - 1) {
            c = next_claim_retry(c.as_ref(), 3000, false);
            assert!(c.is_some(), "上限までは待ち行列に残る");
        }
        assert_eq!(c.expect("at limit-1").attempts, CLAIM_MAX_ATTEMPTS - 1);
        assert!(
            next_claim_retry(c.as_ref(), 3000, false).is_none(),
            "上限に達したら外す"
        );
    }

    #[test]
    fn push_notif_advances_revision_only_when_added() {
        let mut d = AppData::new();
        let n = Notif {
            id: "like:rev-test".into(),
            kind: "like".into(),
            actor_hex: "ab".repeat(32),
            post_key: String::new(),
            text: String::new(),
            at: 1,
            event_at: 0,
        };
        let rev0 = d.notif_rev;
        push_notif(&mut d, n.clone());
        assert_eq!(d.notif_rev, rev0 + 1);
        push_notif(&mut d, n); // 同じ ID は追加しないので進めない
        assert_eq!(d.notif_rev, rev0 + 1);
    }

    fn post(id: &str, author: &str, body: &str, at: u64, refs: Vec<String>) -> CachedPost {
        CachedPost {
            id: id.into(),
            author_hex: author.into(),
            device_hex: "d".repeat(32),
            body: body.into(),
            at,
            created_at: at,
            key_seq: at,
            device_sequence: at.saturating_sub(1),
            refs,
            cw: None,
            poll: None,
            poll_known: true,
        }
    }

    #[test]
    fn post_keys_roundtrip_and_reject_junk() {
        let k = post_key_str(&"ab".repeat(32), &"cd".repeat(16), 42, &"ef".repeat(32));
        let p = parse_post_key(&k).unwrap();
        assert_eq!(p.key_seq, 42);
        assert!(parse_post_key(&format!("{k}.x")).is_none());
        assert!(parse_post_key(&k.replace(".42.", ".-1.")).is_none());
        assert!(parse_post_key(&k.replace(".42.", ".042.")).is_none());
        assert!(parse_post_key("zz.cd.1.ef").is_none());
        // u64::MAX も構文上は有効な連番として通る(ネットワーク入力で panic しないことの前提)。
        // フォールバックの位置計算は checked_add で行う(オーバーフローしない)。
        let max_key = post_key_str(&"ab".repeat(32), &"cd".repeat(16), u64::MAX, &"ef".repeat(32));
        assert_eq!(parse_post_key(&max_key).unwrap().key_seq, u64::MAX);
        let mut positions = vec![u64::MAX];
        if let Some(next) = u64::MAX.checked_add(1) {
            positions.push(next);
        }
        assert_eq!(positions.len(), 1, "u64::MAX + 1 はラップしない");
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
    fn sanitize_refs_keeps_alt_text_case_and_rejects_malformed() {
        let refs = vec![
            "alt:0:Hello World".to_string(),
            "alt:0:Hello World".to_string(),
            "alt:4:too high index".to_string(),
            "alt:1:".to_string(),
            "alt:x:bad index".to_string(),
            format!("alt:2:{}", "a".repeat(MAX_ALT_CHARS + 1)),
        ];
        assert_eq!(
            sanitize_refs(&refs),
            vec!["alt:0:Hello World".to_string()]
        );
        // 多バイト文字 200 個でも参照全体が MAX_REF_LEN に収まるよう切り詰める。
        let long = build_alt_ref(1, &"あ".repeat(MAX_ALT_CHARS)).unwrap();
        assert!(long.len() <= MAX_REF_LEN);
        assert!(valid_ref(&long));
        assert_eq!(build_alt_ref(2, "  Alt Text  ").as_deref(), Some("alt:2:Alt Text"));
        assert_eq!(sanitize_cw(Some(&"注".repeat(MAX_ALT_CHARS * 2))).unwrap().chars().count(), crate::engine::MAX_MOD_CW_CHARS);
        assert_eq!(sanitize_cw(Some("   ")), None);
    }

    #[test]
    fn duplicate_reply_refs_count_once() {
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let target = post_key_str(&me, &"dd".repeat(16), 1, &"ee".repeat(32));
        let mut d = AppData::new();
        d.timeline = vec![post(
            "r1",
            &a,
            "重複した返信参照",
            10,
            vec![format!("re:{target}"), format!("re:{target}")],
        )];
        let agg = aggregate(&d, &me);
        assert_eq!(agg.replies.get(&identity_of_post_key(&target)), Some(&1));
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
        // 集計は同一性キー(連番を落としたもの)で持つ。
        let id = identity_of_post_key(&target);
        assert_eq!(agg.likes.get(&id), Some(&1)); // a は取り消し済み、b だけ
        assert_eq!(agg.replies.get(&id), Some(&1));
        assert_eq!(agg.reposts.get(&id), Some(&1));
        assert!(agg.shown_reposts.contains(&cached_identity(&d.timeline[4])));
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
    fn legacy_notif_id_is_migrated_without_renotifying() {
        let me = "11".repeat(32);
        let alice = "22".repeat(32);
        let eve = "33".repeat(32);
        let target = format!("{me}.00.1.m1");
        let reply = post("r1", &alice, "数日前の返信", 1000, vec![format!("re:{target}")]);
        let mut d = AppData::new();
        // 旧形式 ("reply:{post_id}") の既読通知が既に保存されている状態。
        d.notifications.push(Notif {
            id: "reply:r1".into(),
            kind: "reply".into(),
            actor_hex: alice.clone(),
            post_key: cached_key(&reply),
            text: "数日前の返信".into(),
            at: 1000,
            event_at: 0,
        });
        notify_from_posts(&mut d, &me, std::slice::from_ref(&reply));
        assert_eq!(d.notifications.len(), 1);
        assert_eq!(d.notifications[0].at, 1000, "既存通知の時刻は変えない(再通知・未読化しない)");
        assert_eq!(
            d.notifications[0].id,
            format!("reply:{}.{}.r1", reply.author_hex, reply.device_hex)
        );
        // 別著者が同じ post_id で返信した場合は別通知として追加される。
        let eve_reply = post("r1", &eve, "別の返信", 2000, vec![format!("re:{target}")]);
        notify_from_posts(&mut d, &me, &[eve_reply]);
        assert_eq!(d.notifications.len(), 2);

        // 同一著者の別端末(post_key が異なる)が未移行の旧形式 id と同じ post_id で返信しても衝突しない。
        d.notifications.push(Notif {
            id: "reply:r2".into(),
            kind: "reply".into(),
            actor_hex: alice.clone(),
            post_key: format!("{alice}.{}.1.r2", "aa".repeat(16)),
            text: "旧端末の返信".into(),
            at: 1500,
            event_at: 0,
        });
        let mut alice_other_dev = post("r2", &alice, "別端末の返信", 2500, vec![format!("re:{target}")]);
        alice_other_dev.device_hex = "bb".repeat(16);
        notify_from_posts(&mut d, &me, &[alice_other_dev]);
        assert_eq!(d.notifications.len(), 4);
    }

    #[test]
    fn like_notifications_collapse_and_legacy_duplicates_are_cleaned() {
        let me = "11".repeat(32);
        let alice = "22".repeat(32);
        let target = post_key_str(&me, &"dd".repeat(16), 1, &"ee".repeat(32));
        let mut d = AppData::new();
        let first = post("p1", &alice, "", 10, vec![format!("lk:{target}")]);
        let second = post("p2", &alice, "", 20, vec![format!("lk:{target}")]);
        notify_from_posts(&mut d, &me, std::slice::from_ref(&first));
        let first_at = d.notifications[0].at;
        notify_from_posts(&mut d, &me, std::slice::from_ref(&second));
        let likes: Vec<&Notif> = d.notifications.iter().filter(|n| n.kind == "like").collect();
        assert_eq!(likes.len(), 1, "解除してから反応し直しても通知を増やさない");
        assert_eq!(likes[0].at, first_at, "最初に届いた通知の時刻を保つ");

        // 0.2.0 で作られた旧形式ID + 新形式IDの併存データを、Vault 往復で1件に整理する。
        let mut old = AppData::new();
        old.notifications.push(Notif {
            id: format!("like:{}", first.id),
            kind: "like".into(),
            actor_hex: alice.clone(),
            post_key: target.clone(),
            text: String::new(),
            at: 10,
            event_at: 0,
        });
        old.notifications.push(Notif {
            id: format!("like:{}.{}.{}", first.author_hex, first.device_hex, first.id),
            kind: "like".into(),
            actor_hex: alice.clone(),
            post_key: target.clone(),
            text: String::new(),
            at: 20,
            event_at: 0,
        });
        let round = crate::engine::app_data_from_cbor(&crate::engine::app_data_to_cbor(&old));
        assert_eq!(round.notifications.len(), 1);
        assert!(
            round.notifications[0].id.matches('.').count() >= 2,
            "新形式IDを残す: {}",
            round.notifications[0].id
        );
        assert_eq!(round.notifications[0].at, 10, "既読状態を保つため最初の時刻を残す");

        // 新形式IDが2件(別の反応投稿)残っていても同じ相手・同じ投稿なら1件にする。
        let mut copied = AppData::new();
        for (i, p) in [&first, &second].iter().enumerate() {
            copied.notifications.push(Notif {
                id: format!("like:{}.{}.{}", p.author_hex, p.device_hex, p.id),
                kind: "like".into(),
                actor_hex: alice.clone(),
                post_key: target.clone(),
                text: String::new(),
                at: 10 + i as u64,
                event_at: 0,
            });
        }
        dedupe_notifications(&mut copied.notifications);
        assert_eq!(copied.notifications.len(), 1);
        assert_eq!(copied.notifications[0].at, 10);
    }

    #[test]
    fn votes_count_latest_valid_action_per_account() {
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let b = "33".repeat(32);
        let id = "ee".repeat(32);
        let device = "dd".repeat(16);
        let target = post_key_str(&me, &device, 1, &id);
        let poll_obj = kamelio_core::objects::Poll {
            options: vec!["甲".into(), "乙".into(), "丙".into()],
            end: 100,
            multi: false,
        };
        let mut target_post = post(&id, &me, "質問", 1, vec![]);
        target_post.device_hex = device.clone();
        target_post.key_seq = 1;
        target_post.poll = Some(poll_obj.clone());
        let vote = |choices: &str| format!("{REF_VOTE}{target}:{choices}");
        let mut d = AppData::new();
        d.timeline = vec![
            target_post.clone(),
            post("v1", &a, "", 10, vec![vote("0")]),
            post("v2", &a, "", 20, vec![vote("2")]),
            post("v3", &b, "", 15, vec![vote("1")]),
            post("v4", &b, "", 25, vec![vote("0,2")]),
            post("v5", &a, "", 30, vec![vote("3")]),
            post("v6", &b, "", 101, vec![vote("0")]),
        ];
        let agg = aggregate(&d, &me);
        let info = poll_info_for(&d, &poll_obj, &target, &agg, &me);
        assert_eq!(info.counts, vec![0, 1, 1]);
        assert_eq!(info.total, 2);
        assert!(info.my_votes.is_empty());
        assert!(
            !displayable(&d.timeline[1], &agg),
            "投票だけの投稿はタイムラインに出さない"
        );

        // end ちょうどは数え、超えたものは数えない。終了後の再投票で終了前の票は消えない。
        d.timeline.push(post("v7", &b, "", 100, vec![vote("0")]));
        let agg = aggregate(&d, &me);
        let info = poll_info_for(&d, &poll_obj, &target, &agg, &me);
        assert_eq!(info.counts, vec![1, 0, 1]);
    }

    #[test]
    fn votes_multi_selection_and_own_operation_overlay() {
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let id = "ee".repeat(32);
        let device = "dd".repeat(16);
        let target = post_key_str(&me, &device, 1, &id);
        let poll_obj = kamelio_core::objects::Poll {
            options: vec!["甲".into(), "乙".into(), "丙".into()],
            end: 100,
            multi: true,
        };
        let vote = |choices: &str| format!("{REF_VOTE}{target}:{choices}");
        let mut target_post = post(&id, &me, "質問", 1, vec![]);
        target_post.device_hex = device.clone();
        target_post.key_seq = 1;
        target_post.poll = Some(poll_obj.clone());
        let mut d = AppData::new();
        d.timeline = vec![
            target_post,
            post("v1", &a, "", 10, vec![vote("0,2")]),
            post("v2", &a, "", 20, vec![vote("0,0")]),
            post("v3", &me, "", 15, vec![vote("1")]),
        ];
        d.my_vote_ops.push(VoteOp {
            target: target.clone(),
            post_key: post_key_str(&me, &"ff".repeat(16), 30, &"ff".repeat(32)),
            choices: vec![1, 2],
            at: 30,
            seq: 30,
            dev: "ff".repeat(16),
        });
        let agg = aggregate(&d, &me);
        let info = poll_info_for(&d, &poll_obj, &target, &agg, &me);
        assert_eq!(info.counts, vec![1, 1, 2]);
        assert_eq!(info.total, 2);
        assert_eq!(info.my_votes, vec![1, 2]);
    }

    /// アプリは device_sequence + 1・CLI は device_sequence の位置に投稿を置くため、
    /// 同じ投稿が 2 つの連番で参照されうる(第三者がミラーもできる)。同一性
    /// (著者・端末・post_id)が同じなら、どちらの表記の投票も 1 つの集計に収束する。
    #[test]
    fn votes_with_mirrored_key_alias_converge() {
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let b = "33".repeat(32);
        let id = "ee".repeat(32);
        let device = "dd".repeat(16);
        let key1 = post_key_str(&me, &device, 1, &id); // アプリ式の位置
        let key0 = post_key_str(&me, &device, 0, &id); // ミラー/CLI 式の位置
        let poll_obj = kamelio_core::objects::Poll {
            options: vec!["甲".into(), "乙".into()],
            end: 100,
            multi: false,
        };
        // 作者(自分)は key1 の位置で保持している。
        let mut target_post = post(&id, &me, "質問", 1, vec![]);
        target_post.device_hex = device.clone();
        target_post.key_seq = 1;
        target_post.device_sequence = 0;
        target_post.poll = Some(poll_obj.clone());
        let mut d = AppData::new();
        d.timeline = vec![
            target_post,
            // ミラー側(key0)を指す投票と、アプリ側(key1)を指す投票が混在しても、
            // 同じ投票として 1 つの集計に載る。
            post("v1", &a, "", 10, vec![format!("{REF_VOTE}{key0}:0")]),
            post("v2", &b, "", 15, vec![format!("{REF_VOTE}{key1}:1")]),
        ];
        let agg = aggregate(&d, &me);
        // どちらの表記で聞いても同じ結果になる。
        for key in [&key0, &key1] {
            let info = poll_info_for(&d, &poll_obj, key, &agg, &me);
            assert_eq!(info.counts, vec![1, 1], "key {key} での集計");
            assert_eq!(info.total, 2);
        }
    }

    /// 自分の投票操作の対象がミラー側の表記で記録されていても、作者側の
    /// キャッシュ位置の投票として重ねられる(端末間で表記がずれても投票が消えない)。
    #[test]
    fn own_vote_op_matches_across_key_alias() {
        let me = "11".repeat(32);
        let id = "ee".repeat(32);
        let device = "dd".repeat(16);
        let key1 = post_key_str(&me, &device, 1, &id);
        let key0 = post_key_str(&me, &device, 0, &id);
        let poll_obj = kamelio_core::objects::Poll {
            options: vec!["甲".into(), "乙".into()],
            end: 100,
            multi: false,
        };
        let mut target_post = post(&id, &me, "質問", 1, vec![]);
        target_post.device_hex = device.clone();
        target_post.key_seq = 1;
        target_post.device_sequence = 0;
        target_post.poll = Some(poll_obj.clone());
        let mut d = AppData::new();
        d.timeline = vec![target_post];
        // 操作の対象はミラー側の表記(他端末が CLI 式で記録したものが同期された形)。
        d.my_vote_ops.push(VoteOp {
            target: key0.clone(),
            post_key: post_key_str(&me, &"ff".repeat(16), 30, &"ff".repeat(32)),
            choices: vec![1],
            at: 30,
            seq: 30,
            dev: "ff".repeat(16),
        });
        let agg = aggregate(&d, &me);
        let info = poll_info_for(&d, &poll_obj, &key1, &agg, &me);
        assert_eq!(info.my_votes, vec![1]);
        assert_eq!(info.counts, vec![0, 1]);
    }

    /// 投票の取消し(dl:)がミラー側の表記で届いても、連番つきの表記で記録した
    /// 投票操作に効く(削除の照合も同一性ベース)。
    #[test]
    fn vote_cancellation_matches_across_key_alias() {
        let me = "11".repeat(32);
        let vote_key1 = post_key_str(&me, &"ff".repeat(16), 31, &"ff".repeat(32));
        let vote_key0 = post_key_str(&me, &"ff".repeat(16), 30, &"ff".repeat(32));
        let mut d = AppData::new();
        // 投票投稿の削除がミラー側の連番で届く。
        d.timeline = vec![post("t1", &me, "", 40, vec![format!("{REF_DELETE}{vote_key0}")])];
        assert!(vote_op_deleted(&d, &vote_key1));
        // 別の投稿を指す削除では取り消されない。
        let other = post_key_str(&me, &"ff".repeat(16), 31, &"ab".repeat(32));
        assert!(!vote_op_deleted(&d, &other));
    }

    /// 削除がミラー側の表記で届いても投稿は表示から外れ、反応も数えない。
    #[test]
    fn deletion_matches_across_key_alias() {
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let id = "ee".repeat(32);
        let device = "dd".repeat(16);
        let key1 = post_key_str(&a, &device, 1, &id);
        let key0 = post_key_str(&a, &device, 0, &id);
        // a の投稿を key1 の位置で保持し、削除は key0 の表記で届く。
        let mut target_post = post(&id, &a, "本文", 1, vec![]);
        target_post.device_hex = device.clone();
        target_post.key_seq = 1;
        target_post.device_sequence = 0;
        let mut d = AppData::new();
        d.timeline = vec![
            target_post.clone(),
            post("d1", &a, "", 50, vec![format!("{REF_DELETE}{key0}")]),
            post("l1", &me, "", 60, vec![format!("{REF_LIKE}{key1}")]),
        ];
        let agg = aggregate(&d, &me);
        assert!(!displayable(&target_post, &agg));
        // 削除された投稿への反応は数えない。
        assert!(!agg.likes.contains_key(&identity_of_post_key(&key1)));
    }

    /// 複数の vt: 参照を持つ投稿は投票として扱わない。検証は最初の参照しか見ない
    /// ため、2 件目以降を数えると囮の参照で対象ごとの枠を迂回できてしまう。
    #[test]
    fn cancelled_vote_does_not_revive_after_tombstone_evicted() {
        // 取消し済みの投票が、削除の投稿(墓標)の押し出しで復活しない。
        // 削除は確かめた時点で対象の同一性が記録され、再通知でも入らない。
        let me = "11".repeat(32);
        let bob = "22".repeat(32);
        let mut d = AppData::new();
        let poll_key = post_key_str(&me, &"aa".repeat(16), 1, &"bb".repeat(32));
        // 投票の投稿と参照するキーは同一性(著者・端末・post_id)が揃っている必要がある。
        let vdev = "cc".repeat(16);
        let vid_post = "dd".repeat(32);
        let vote_key = post_key_str(&bob, &vdev, 1, &vid_post);
        let mut vote = post(&vid_post, &bob, "", 10, vec![format!("vt:{poll_key}:0")]);
        vote.device_hex = vdev.clone();
        assert!(insert_inbound(&mut d, &vote));
        assert!(d.inbound.iter().any(|p| p.id == vid_post));
        // 墓標(著者一致の dl:)を入れると、対象はその場で inbound から外れる。
        let tomb = post("t1", &bob, "", 11, vec![format!("dl:{vote_key}")]);
        assert!(insert_inbound(&mut d, &tomb));
        assert!(
            !d.inbound.iter().any(|p| p.id == vid_post),
            "削除の適用で対象は inbound から外れる"
        );
        let vid = identity_of_post_key(&vote_key);
        assert!(d.inbound_deleted.contains(&vid));
        // 墓標を(洪水で押し出されたつもりで)直接取り除く。
        d.inbound.retain(|p| p.id != "t1");
        // 集計でも消えている(記録が残っている)。
        let agg = aggregate(&d, &me);
        assert!(agg.deleted.contains(&vid));
        // 投票が再通知されても入らない(復活しない)。
        assert!(!insert_inbound(&mut d, &vote));
        assert!(!d.inbound.iter().any(|p| p.id == vid_post));
    }

    #[test]
    fn foreign_author_cannot_delete_others_posts_via_refs() {
        // 第三者の投稿に書かれた他人の投稿への dl: は無効(記録されない)。
        let bob = "22".repeat(32);
        let eve = "33".repeat(32);
        let mut d = AppData::new();
        let vote_key = post_key_str(&bob, &"cc".repeat(16), 1, &"dd".repeat(32));
        let fake_tomb = post("t1", &eve, "", 11, vec![format!("dl:{vote_key}")]);
        let targets = author_valid_delete_targets(&fake_tomb);
        assert!(targets.is_empty(), "著者一致でない dl: は無効");
        insert_inbound(&mut d, &fake_tomb);
        assert!(d.inbound_deleted.is_empty());
    }

    #[test]
    fn determinate_bookmark_beats_indeterminate_timeline_copy() {
        // タイムラインに未確定(旧版の保存分)の写ししかなくても、確定済みの
        // ブックマークがあればそちらを返す(オフラインでも投票できるように)。
        let author = "22".repeat(32);
        let device = "cc".repeat(16);
        let post_id = "dd".repeat(32);
        let key = post_key_str(&author, &device, 5, &post_id);
        let mut d = AppData::new();
        let mut stale = post(&post_id, &author, "質問", 10, vec![]);
        stale.device_hex = device.clone();
        stale.key_seq = 5;
        stale.device_sequence = 4;
        stale.poll = None;
        stale.poll_known = false; // 旧版の保存分(未確定)
        d.timeline.push(stale);
        let poll = crate::engine::Poll {
            options: vec!["甲".into(), "乙".into()],
            end: 1_800_000_000,
            multi: false,
        };
        d.bookmarks.push(crate::engine::Bookmark {
            key: key.clone(),
            author_hex: author.clone(),
            body: "質問".into(),
            at: 10,
            atts: vec![],
            created_at: 10,
            device_sequence: 4,
            poll: Some(poll),
            poll_known: true, // 確定済み
        });
        let foreign = std::collections::VecDeque::new();
        let (found, indeterminate) = find_cached_full(&d, &foreign, &key).expect("見つかる");
        assert!(!indeterminate, "確定済みのブックマークが返る");
        assert!(found.poll.is_some());
    }

    #[test]
    fn deletion_records_are_capped_per_author() {
        // 1 人の攻撃者が自分の投稿への削除を量産しても、追い出せるのは
        // 自分の分まで。第三者の取消しの記録は残る。
        let bob = "22".repeat(32);
        let eve = "33".repeat(32);
        let mut d = AppData::new();
        // Bob(正当な投票者)の取消しの記録。対象の票が手元にある状態で届く
        // (実績のある削除なので保護レーンに入る)。
        let bob_key = post_key_str(&bob, &"cc".repeat(16), 1, &"dd".repeat(32));
        let bob_id = identity_of_post_key(&bob_key);
        let mut bob_vote = post(&"dd".repeat(32), &bob, "", 10, vec!["vt:x:0".into()]);
        bob_vote.device_hex = "cc".repeat(16);
        d.inbound.push(bob_vote);
        record_deletions_pub(&mut d, std::slice::from_ref(&bob_id));
        assert!(d.inbound_deleted.contains(&bob_id));
        // Eve が自分の投稿への削除を上限の 2 倍量産する。
        for i in 0..(MAX_INBOUND_DELETED_PER_AUTHOR * 2) {
            let k = post_key_str(&eve, &"ee".repeat(16), 1, &format!("{:0>64}", format!("{i:x}")));
            let id = identity_of_post_key(&k);
            record_deletions_pub(&mut d, std::slice::from_ref(&id));
        }
        // Bob の記録は残っている。
        assert!(
            d.inbound_deleted.contains(&bob_id),
            "攻撃者の洪水で第三者の取消しの記録は追い出されない"
        );
        // Eve の分は著者ごとの上限に収まっている。
        let eve_count = d
            .inbound_deleted
            .iter()
            .filter(|x| x.starts_with(&eve))
            .count();
        assert!(
            eve_count <= MAX_INBOUND_DELETED_PER_AUTHOR,
            "攻撃者の記録は著者ごとの上限に収まる: {eve_count}"
        );
    }

    #[test]
    fn same_post_id_across_authors_stays_distinct() {
        // post_id は攻撃者が選べる。別の著者の同じ post_id の投稿は別物として
        // 残り、一方の反応が他方を消さない。
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let eve = "33".repeat(32);
        let target = post_key_str(&me, &"dd".repeat(16), 1, &"ee".repeat(32));
        let mut d = AppData::new();
        // 同一 post_id "x" で、a は本物の投票・eve は囮の投稿。
        d.timeline = vec![
            post("x", &eve, "decoy", 10, vec![]),
            post("x", &a, "", 11, vec![format!("lk:{target}")]),
        ];
        let agg = aggregate(&d, &me);
        let id = identity_of_post_key(&target);
        assert_eq!(
            agg.likes.get(&id),
            Some(&1),
            "同一 post_id の囮があっても本物の反応は数える"
        );
    }

    #[test]
    fn votes_with_multiple_refs_count_nothing() {
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let id = "ee".repeat(32);
        let device = "dd".repeat(16);
        let target = post_key_str(&me, &device, 1, &id);
        let decoy = post_key_str(&a, &device, 1, &"ab".repeat(32));
        let poll_obj = kamelio_core::objects::Poll {
            options: vec!["甲".into(), "乙".into()],
            end: 100,
            multi: false,
        };
        let mut target_post = post(&id, &me, "質問", 1, vec![]);
        target_post.device_hex = device.clone();
        target_post.key_seq = 1;
        target_post.device_sequence = 0;
        target_post.poll = Some(poll_obj.clone());
        let mut d = AppData::new();
        d.timeline = vec![
            target_post,
            // 囮を先に、本命を後に。いずれも数えない。
            post(
                "v1",
                &a,
                "",
                10,
                vec![
                    format!("{REF_VOTE}{decoy}:0"),
                    format!("{REF_VOTE}{target}:1"),
                ],
            ),
            // 正しく 1 件だけの投票は数える。
            post("v2", &a, "", 20, vec![format!("{REF_VOTE}{target}:0")]),
        ];
        let agg = aggregate(&d, &me);
        let info = poll_info_for(&d, &poll_obj, &target, &agg, &me);
        assert_eq!(info.counts, vec![1, 0], "複数参照の分は入らない");
        assert_eq!(info.total, 1);
        assert!(vote_target_of(&d.timeline[1]).is_none());
        assert!(vote_target_of(&d.timeline[2]).is_some());
    }

    #[test]
    fn votes_ignore_non_empty_body() {
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let id = "ee".repeat(32);
        let device = "dd".repeat(16);
        let target = post_key_str(&me, &device, 1, &id);
        let poll_obj = kamelio_core::objects::Poll {
            options: vec!["甲".into(), "乙".into(), "丙".into()],
            end: 100,
            multi: false,
        };
        let mut target_post = post(&id, &me, "質問", 1, vec![]);
        target_post.device_hex = device.clone();
        target_post.key_seq = 1;
        target_post.poll = Some(poll_obj.clone());
        let vote = |choices: &str| format!("{REF_VOTE}{target}:{choices}");
        let mut d = AppData::new();
        d.timeline = vec![
            target_post,
            post("v1", &a, "", 10, vec![vote("0")]),
            // 本文を持つ投稿は vote の形を満たさない。新しくても集計しない。
            post("v2", &a, "これは投票ではない", 50, vec![vote("2")]),
        ];
        let agg = aggregate(&d, &me);
        let info = poll_info_for(&d, &poll_obj, &target, &agg, &me);
        assert_eq!(info.counts, vec![1, 0, 0]);
        assert_eq!(info.total, 1);
    }

    #[test]
    fn votes_order_by_signed_device_sequence_not_key_seq() {
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let id = "ee".repeat(32);
        let device = "dd".repeat(16);
        let target = post_key_str(&me, &device, 1, &id);
        let poll_obj = kamelio_core::objects::Poll {
            options: vec!["甲".into(), "乙".into(), "丙".into()],
            end: 100,
            multi: false,
        };
        let mut target_post = post(&id, &me, "質問", 1, vec![]);
        target_post.device_hex = device.clone();
        target_post.key_seq = 1;
        target_post.poll = Some(poll_obj.clone());
        let vote = |choices: &str| format!("{REF_VOTE}{target}:{choices}");
        let mut first = post("v1", &a, "", 10, vec![vote("0")]);
        first.key_seq = 100;
        first.device_sequence = 5;
        let mut second = post("v2", &a, "", 10, vec![vote("2")]);
        // アプリ/CLI でキー連番は 1 ずれうる。小さい key_seq でも署名済みの
        // device_sequence が新しければこちらが最後の操作。
        second.key_seq = 1;
        second.device_sequence = 6;
        let mut d = AppData::new();
        d.timeline = vec![target_post, first, second];
        let agg = aggregate(&d, &me);
        let info = poll_info_for(&d, &poll_obj, &target, &agg, &me);
        assert_eq!(info.counts, vec![0, 0, 1]);
        assert_eq!(info.total, 1);
    }

    #[test]
    fn own_vote_deletion_and_after_end_operations_fall_back() {
        let me = "11".repeat(32);
        let id = "ee".repeat(32);
        let device = "dd".repeat(16);
        let target = post_key_str(&me, &device, 1, &id);
        let poll_obj = kamelio_core::objects::Poll {
            options: vec!["甲".into(), "乙".into(), "丙".into()],
            end: 100,
            multi: false,
        };
        let op = |seq: u64, choice: u32| VoteOp {
            target: target.clone(),
            post_key: post_key_str(&me, &"ff".repeat(16), seq, &format!("{:064x}", 0x100 + seq)),
            choices: vec![choice],
            at: seq,
            seq,
            dev: "ff".repeat(16),
        };
        let mut d = AppData::new();
        d.my_vote_ops = vec![op(90, 0), op(95, 1), op(101, 2)];
        d.deleted_posts = vec![d.my_vote_ops[1].post_key.clone()];
        let agg = aggregate(&d, &me);
        let info = poll_info_for(&d, &poll_obj, &target, &agg, &me);
        assert_eq!(
            info.my_votes,
            vec![0],
            "終了後の操作と削除した操作は飛ばして、1 つ前の有効な投票に戻る"
        );
        assert_eq!(info.counts, vec![1, 0, 0]);
    }

    #[test]
    fn inbound_vote_quotas_keep_lanes_bounded() {
        let me = "11".repeat(32);
        let device = "dd".repeat(16);
        let target = post_key_str(&me, &device, 1, &"ee".repeat(32));
        let mut d = AppData::new();
        let voter = "22".repeat(32);
        for i in 0..MAX_INBOUND_VOTES_PER_AUTHOR_TARGET + 2 {
            let id = format!("{:064x}", 0x1000 + i);
            let p = post(
                &id,
                &voter,
                "",
                (10 + i) as u64,
                vec![format!("{REF_VOTE}{target}:0")],
            );
            assert!(insert_inbound(&mut d, &p));
        }
        let same_author = d
            .inbound
            .iter()
            .filter(|p| p.author_hex == voter && vote_target_of(p).as_deref() == Some(target.as_str()))
            .count();
        assert_eq!(same_author, MAX_INBOUND_VOTES_PER_AUTHOR_TARGET);

        let mut by_target = AppData::new();
        for i in 0..MAX_INBOUND_VOTES_PER_TARGET + 2 {
            let author = format!("{:064x}", 0x2000 + i);
            let id = format!("{:064x}", 0x3000 + i);
            let p = post(
                &id,
                &author,
                "",
                (10 + i) as u64,
                vec![format!("{REF_VOTE}{target}:0")],
            );
            insert_inbound(&mut by_target, &p);
        }
        let target_count = by_target
            .inbound
            .iter()
            .filter(|p| vote_target_of(p).as_deref() == Some(target.as_str()))
            .count();
        assert_eq!(target_count, MAX_INBOUND_VOTES_PER_TARGET);

        let mut lanes = AppData::new();
        for t in 0..5usize {
            let tid = format!("{:064x}", 0x4000 + t);
            let target = post_key_str(&me, &device, 1, &tid);
            for i in 0..60usize {
                let author = format!("{:064x}", 0x5000 + t * 100 + i);
                let id = format!("{:064x}", 0x6000 + t * 100 + i);
                let p = post(
                    &id,
                    &author,
                    "",
                    (10 + t * 100 + i) as u64,
                    vec![format!("{REF_VOTE}{target}:0")],
                );
                insert_inbound(&mut lanes, &p);
            }
        }
        let vote_count = |d: &AppData| {
            d.inbound
                .iter()
                .filter(|p| vote_target_of(p).is_some())
                .count()
        };
        assert_eq!(vote_count(&lanes), MAX_INBOUND_VOTES);
        for i in 0..500usize {
            let id = format!("{:064x}", 0x7000 + i);
            let author = format!("{:064x}", 0x8000 + i);
            let p = post(&id, &author, "反応", (1000 + i) as u64, vec![]);
            insert_inbound(&mut lanes, &p);
        }
        assert!(lanes.inbound.len() <= MAX_INBOUND);
        assert_eq!(
            vote_count(&lanes),
            MAX_INBOUND_VOTES,
            "投票以外の洪水で確かめた投票を押し出さない"
        );
    }

    #[test]
    fn inbound_vote_lane_prefers_followed_authors() {
        let me = "11".repeat(32);
        let device = "dd".repeat(16);
        let target = post_key_str(&me, &device, 1, &"ee".repeat(32));
        let friend = "aa".repeat(32);
        let mut d = AppData::new();
        d.contacts.push(Contact {
            account_hex: friend.clone(),
            display_name: "知人".into(),
            devices: Vec::new(),
            bio: String::new(),
            avatar: String::new(),
            follow: true,
            verified_fp: String::new(),
            profile_version: 0,
        });
        // フォロー外の未来日付の投票で対象の枠を埋める。
        for i in 0..MAX_INBOUND_VOTES_PER_TARGET {
            let author = format!("{:064x}", 0x9100 + i);
            let id = format!("{:064x}", 0x9200 + i);
            let p = post(
                &id,
                &author,
                "",
                (100_000 + i) as u64,
                vec![format!("{REF_VOTE}{target}:0")],
            );
            assert!(insert_inbound(&mut d, &p));
        }
        // フォロー済みの投票はスタンプが古くてもフォロー外を押し出して入る。
        let friend_vote = post(
            &"9300".repeat(16),
            &friend,
            "",
            10,
            vec![format!("{REF_VOTE}{target}:1")],
        );
        assert!(
            insert_inbound(&mut d, &friend_vote),
            "フォロー済みの正規投票は未来日付のフォロー外に負けない"
        );
        assert!(
            d.inbound.iter().any(|p| p.author_hex == friend),
            "フォロー済みの投票が残る"
        );

        // 逆にフォロー済みで埋まった枠には、フォロー外の未来日付は入れない。
        let target2 = post_key_str(&me, &device, 1, &"ff".repeat(32));
        let mut friends_only = AppData::new();
        friends_only.contacts = d.contacts.clone();
        for i in 0..MAX_INBOUND_VOTES_PER_TARGET {
            let author = format!("{:064x}", i);
            friends_only.contacts.push(Contact {
                account_hex: author.clone(),
                display_name: String::new(),
                devices: Vec::new(),
                bio: String::new(),
                avatar: String::new(),
                follow: true,
                verified_fp: String::new(),
            profile_version: 0,
            });
            let id = format!("{:064x}", 0x9400 + i);
            let p = post(
                &id,
                &author,
                "",
                (10 + i) as u64,
                vec![format!("{REF_VOTE}{target2}:0")],
            );
            assert!(insert_inbound(&mut friends_only, &p));
        }
        let sybil = post(
            &"9500".repeat(16),
            &"99".repeat(32),
            "",
            u64::MAX / 2,
            vec![format!("{REF_VOTE}{target2}:0")],
        );
        assert!(
            !insert_inbound(&mut friends_only, &sybil),
            "フォロー済みで埋まった枠はフォロー外の未来日付で破れない"
        );
    }

    #[test]
    fn notifications_respect_mutes() {
        let me = "11".repeat(32);
        let a = "22".repeat(32);
        let target = post_key_str(&me, &"dd".repeat(16), 1, &"ee".repeat(32));
        let mut d = AppData::new();
        d.muted_words = vec!["Spoiler".into()];
        // 語句をミュートした返信は通知にしない。
        notify_from_posts(
            &mut d,
            &me,
            &[post(
                "p1",
                &a,
                "big SPOILER here",
                10,
                vec![format!("re:{target}")],
            )],
        );
        assert!(d.notifications.is_empty());
        notify_from_posts(
            &mut d,
            &me,
            &[post("p2", &a, "hello", 11, vec![format!("re:{target}")])],
        );
        assert_eq!(d.notifications.len(), 1);
        let n = |kind: &str, text: &str| Notif {
            id: format!("{kind}:x"),
            kind: kind.into(),
            actor_hex: a.clone(),
            post_key: String::new(),
            text: text.into(),
            at: 1,
            event_at: 0,
        };
        // 後からミュートしたものも、一覧・バッジで隠す。グループ名などの補足は語句で隠さない。
        assert!(!notif_visible(&d, &n("mention", "a spoiler")));
        assert!(notif_visible(&d, &n("group_invite", "spoiler group")));
        assert!(notif_visible(&d, &n("reply", "fine")));
        d.muted_accounts.push(a.clone());
        assert!(!notif_visible(&d, &n("follow", "")));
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
            ..Default::default()
        };
        let back = AppMeta::decode(&m.encode().unwrap());
        assert_eq!(back.atts, m.atts);
        assert_eq!(back.sync_peer, m.sync_peer);
        assert_eq!(back.follow, m.follow);
        assert!(AppMeta::default().encode().is_none());
        // 消えるメッセージのヒント: 秒と設定時刻はそろって載り、デコードで戻る。
        let dm = AppMeta {
            disappear_ttl: Some(86_400),
            disappear_set_at: Some(1_234_567),
            ..Default::default()
        };
        let back = AppMeta::decode(&dm.encode().unwrap());
        assert_eq!(back.disappear_ttl, Some(86_400));
        assert_eq!(back.disappear_set_at, Some(1_234_567));
        // 片方だけのヒントは載らない(半端なヒントを流さない)。
        let half = AppMeta {
            disappear_ttl: Some(86_400),
            ..Default::default()
        };
        if let Some(enc) = half.encode() {
            let back = AppMeta::decode(&enc);
            assert!(
                back.disappear_ttl.is_none() && back.disappear_set_at.is_none(),
                "片方だけのヒントはワイヤに載らない"
            );
        }
        // 型違いのヒント欄は読み飛ばす。
        let bad = kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("dt", Value::text("86400")),
        ]))
        .unwrap();
        let j = AppMeta::decode(&bad);
        assert!(j.disappear_ttl.is_none() && j.disappear_set_at.is_none());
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

    #[test]
    fn display_cache_write_is_dropped_after_session_generation_changes() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kamelio-display-cache-test-{}-{nanos}",
            std::process::id()
        ));
        let state = AppState::new(dir.clone(), dir.join("kamelio-vault.bin"), None);
        let viewer = "9e".repeat(32);
        extras::forget_identities(&viewer);
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let scope = ViewerScope {
            gen,
            viewer_hex: viewer.clone(),
            route: NetRoute::from_data(&AppData::new()),
        };
        let found = "9f".repeat(32);
        let missed = "a0".repeat(32);
        let late = "a1".repeat(32);

        remember_display_for_viewer(&state, &scope, &found, "Alice", "avatar");
        remember_display_for_viewer(&state, &scope, &missed, "", "");
        assert_eq!(
            extras::cached_identity(&viewer, &found),
            Some(("Alice".to_string(), "avatar".to_string()))
        );
        assert!(!extras::needs_name_lookup(&viewer, &missed));

        state
            .session_gen
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        remember_display_for_viewer(&state, &scope, &late, "Bob", "avatar");
        remember_display_for_viewer(&state, &scope, &late, "", "");
        assert_eq!(extras::cached_identity(&viewer, &late), None);
        assert!(extras::needs_name_lookup(&viewer, &late));
        extras::forget_identities(&viewer);
    }

    #[test]
    fn generation_crossed_public_results_are_discarded() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kamelio-public-generation-test-{}-{nanos}",
            std::process::id()
        ));
        let state = AppState::new(dir.clone(), dir.join("kamelio-vault.bin"), None);
        let viewer = "11".repeat(32);
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let scope = ViewerScope {
            gen,
            viewer_hex: viewer.clone(),
            route: NetRoute::from_data(&AppData::new()),
        };
        let target = post_key_str(&viewer, &"dd".repeat(16), 1, &"ee".repeat(32));
        let author = "22".repeat(32);
        let posts = vec![post(
            &"ab".repeat(32),
            &author,
            "reply",
            10,
            vec![format!("re:{target}")],
        )];

        state
            .session_gen
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            record_public_page_results(&state, &scope, &posts, true).unwrap_err(),
            ACCOUNT_SWITCHED
        );
        assert_eq!(
            remember_foreign_for_viewer(&state, &scope, &posts).unwrap_err(),
            ACCOUNT_SWITCHED
        );
        assert!(state.foreign_posts.lock().unwrap().is_empty());
        assert!(state.app_data.lock().unwrap().notifications.is_empty());
    }

    #[test]
    fn older_public_pages_do_not_create_notifications() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kamelio-public-old-page-test-{}-{nanos}",
            std::process::id()
        ));
        let state = AppState::new(dir.clone(), dir.join("kamelio-vault.bin"), None);
        let viewer = "11".repeat(32);
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let scope = ViewerScope {
            gen,
            viewer_hex: viewer.clone(),
            route: NetRoute::from_data(&AppData::new()),
        };
        let target = post_key_str(&viewer, &"dd".repeat(16), 1, &"ee".repeat(32));
        let author = "22".repeat(32);
        let old_reply = vec![post(
            &"ab".repeat(32),
            &author,
            "古い返信",
            10,
            vec![format!("re:{target}")],
        )];

        // 過去ページ・検索結果相当(false)では通知を作らず、一時キャッシュだけに入れる。
        // (最新ページ相当(true)で通知されることは e2e_public_timeline で確かめている)
        record_public_page_results(&state, &scope, &old_reply, false).unwrap();
        assert!(state.app_data.lock().unwrap().notifications.is_empty());
        assert!(state
            .foreign_posts
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.body == "古い返信"));
    }

    /// vt: と他の参照(ul:/dl:)を抱き合わせた投稿は投票ではない — 抱き合わせると
    /// 関わり判定や受付ゲートを潜って投票の受付枠を正当な票以外に消費させられる。
    #[test]
    fn bundled_refs_are_not_votes() {
        let me = "11".repeat(32);
        let bob = "22".repeat(32);
        let mut d = AppData::new();
        let poll_key = post_key_str(&me, &"aa".repeat(16), 1, &"bb".repeat(32));
        let dummy_target = post_key_str(&bob, &"cc".repeat(16), 1, &"dd".repeat(32));
        // vt: 単体のものは投票。
        let pure = post("v1", &bob, "", 10, vec![format!("vt:{poll_key}:0")]);
        assert!(vote_target_of(&pure).is_some());
        // ul: との抱き合わせは投票ではない。
        let bundled_ul = post(
            "v2",
            &bob,
            "",
            10,
            vec![format!("ul:{poll_key}"), format!("vt:{dummy_target}:0")],
        );
        assert!(vote_target_of(&bundled_ul).is_none(), "ul: 抱き合わせは投票でない");
        // dl: との抱き合わせも投票ではない。
        let bundled_dl = post(
            "v3",
            &bob,
            "",
            10,
            vec![format!("dl:{poll_key}"), format!("vt:{dummy_target}:0")],
        );
        assert!(vote_target_of(&bundled_dl).is_none(), "dl: 抱き合わせは投票でない");
        // 集計でも数えない: poll を用意して抱き合わせの「投票」を入れても total は増えない。
        let mut poll_post = post(&"bb".repeat(32), &me, "質問", 1, vec![]);
        poll_post.device_hex = "aa".repeat(16);
        poll_post.key_seq = 1;
        poll_post.poll = Some(kamelio_core::objects::Poll {
            options: vec!["はい".into(), "いいえ".into()],
            end: u64::MAX,
            multi: false,
        });
        d.timeline = vec![poll_post];
        assert!(insert_inbound(&mut d, &pure));
        assert!(insert_inbound(&mut d, &bundled_ul));
        let agg = aggregate(&d, &me);
        let pid = identity_of_post_key(&poll_key);
        let total = agg.votes.get(&pid).map(|v| v.len()).unwrap_or(0);
        assert_eq!(total, 1, "pure な投票だけが数えられる");
    }

    /// フォロー外のシビルが投機的な削除を量産しても、実績のある取消しの記録
    /// (保護レーン)は追い出されない。
    #[test]
    fn speculative_deletions_cannot_flush_protected_records() {
        let me = "11".repeat(32);
        let bob = "22".repeat(32);
        let mut d = AppData::new();
        // bob はフォロー外(連絡先に入れない)。bob の投票を inbound に持っている状態で
        // bob の取消しが届く — 対象を実際に消すので保護レーンに入る。
        let poll_key = post_key_str(&me, &"aa".repeat(16), 1, &"bb".repeat(32));
        let vdev = "cc".repeat(16);
        let vid_post = "dd".repeat(32);
        let vote_key = post_key_str(&bob, &vdev, 1, &vid_post);
        let mut vote = post(&vid_post, &bob, "", 10, vec![format!("vt:{poll_key}:0")]);
        vote.device_hex = vdev.clone();
        assert!(insert_inbound(&mut d, &vote));
        let tomb = post("t1", &bob, "", 11, vec![format!("dl:{vote_key}")]);
        assert!(insert_inbound(&mut d, &tomb));
        let vid = identity_of_post_key(&vote_key);
        assert!(
            d.inbound_deleted.contains(&vid),
            "実績のある取消しは保護レーンに入る"
        );
        // 64 のシビルがそれぞれ 16 件ずつ架空の対象への削除を入れる(著者ごと枠は 16)。
        for s in 0..64u32 {
            let sybil = format!("{:064x}", 0x1000 + s);
            for n in 0..16u32 {
                let fake_key = post_key_str(&sybil, &"ee".repeat(16), 1, &format!("{:064x}", n + s * 16));
                let t = post(&format!("ft{}", n), &sybil, "", 20, vec![format!("dl:{fake_key}")]);
                insert_inbound(&mut d, &t);
            }
        }
        assert!(
            d.inbound_deleted.contains(&vid),
            "保護レーンの取消しは投機的な洪水で追い出されない"
        );
        // 投機的レーンは小さい共有枠に収まっている。
        assert!(
            d.inbound_deleted_speculative.len() <= MAX_INBOUND_DELETED_SPECULATIVE,
            "投機的レーンは共有枠内: {}",
            d.inbound_deleted_speculative.len()
        );
        // 取消し済みの票は復活しない。
        assert!(!insert_inbound(&mut d, &vote));
    }

    /// 削除の記録はタイムラインからも対象を外す — 残っていると記録を失ったとき
    /// 集計で復活する。
    #[test]
    fn recorded_deletion_removes_from_timeline() {
        let bob = "22".repeat(32);
        let mut d = AppData::new();
        let vid_post = "dd".repeat(32);
        let mut vote = post(&vid_post, &bob, "", 10, vec!["vt:x:0".into()]);
        vote.device_hex = "cc".repeat(16);
        d.timeline = vec![vote.clone()];
        let vote_key = post_key_str(&bob, &"cc".repeat(16), 1, &vid_post);
        record_deletions_in(&mut d, &[identity_of_post_key(&vote_key)]);
        assert!(
            !d.timeline.iter().any(|p| p.id == vid_post),
            "タイムラインからも外れる"
        );
    }

    /// merge_vote_op は枠で即座に追い出される古い操作では変更なし(false)を返す。
    #[test]
    fn merge_vote_op_evicted_immediately_returns_false() {
        let target = post_key_str(&"11".repeat(32), &"aa".repeat(16), 1, &"bb".repeat(32));
        let mut ops: Vec<VoteOp> = Vec::new();
        // 対象の枠(MAX_VOTE_OPS_PER_TARGET)を新しい操作で埋める。
        for i in 0..MAX_VOTE_OPS_PER_TARGET {
            let key = post_key_str(&"22".repeat(32), &"cc".repeat(16), 1, &format!("{:064x}", i + 1));
            assert!(merge_vote_op(&mut ops, &target, &key, &[0], 1000 + i as u64, i as u64, "d"));
        }
        // それより古い操作は入れても即座に枠から溢れる — 変更なしと返るべき。
        let old_key = post_key_str(&"22".repeat(32), &"cc".repeat(16), 1, &"ff".repeat(32));
        assert!(
            !merge_vote_op(&mut ops, &target, &old_key, &[0], 1, 0, "d"),
            "即座に追い出される古い操作では false"
        );
    }

    /// タイトル用の合計は DM/グループ発言の通知を二重に数えない。
    #[test]
    fn badge_total_excludes_message_notifications_from_general_count() {
        let mut d = AppData::new();
        d.notif_seen_at = 50;
        let n = |id: &str, kind: &str, at: u64| Notif {
            id: id.into(),
            kind: kind.into(),
            actor_hex: "aa".repeat(32),
            post_key: String::new(),
            text: String::new(),
            at,
            event_at: 0,
        };
        d.notifications.push(n("like:1", "like", 100));
        d.notifications.push(n("follow:aa", "follow", 100));
        d.notifications.push(n("dm:bb", "dm", 100));
        d.notifications.push(n("gmsg:cc", "group_message", 100));
        d.notifications.push(n("old", "like", 10));
        let (notifications, dm, groups, total) =
            count_badges(&d, &"11".repeat(32), &[]);
        assert_eq!((notifications, dm, groups), (4, 0, 0));
        assert_eq!(total, 2, "メッセージ通知は会話の未読数と重複させない");
    }
}
