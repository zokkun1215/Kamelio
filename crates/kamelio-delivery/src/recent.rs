//! 「みんなの投稿」の索引 — このノードが受け取った掲載希望の投稿の新しい順の一覧。
//!
//! 投稿者が署名済みの投稿で `visibility = "listed"` を選んだものだけを載せる
//! (第三者が他人の投稿を勝手に載せることはできない — 印は署名の内側にある)。
//! 載せる前にノードが署名を確かめる: 同じノードに置かれたルート鍵(自己証明)→
//! 端末リスト(ルート鍵で署名・期限内)→ 投稿(端末鍵で署名)。確かめられない投稿は
//! 載せない(偽の投稿で一覧を埋めさせない)。クライアントも取得後に同じ検証をする。
//!
//! 索引はメモリ上だけに持ち、起動時に保管中の投稿から作り直す(ジャーナルに新しい
//! 記録の種類を足さない)。件数は全体 `RECENT_CAP`、著者あたり `PER_AUTHOR_CAP` まで。

use std::collections::{BTreeSet, HashMap};

use kamelio_core::hybrid::HybridVerifyingKey;
use kamelio_core::objects::{DeviceList, PublicPost, SignedObject};

/// 掲載を希望する投稿の visibility。
pub const LISTED_VISIBILITY: &str = "listed";
/// 索引の上限件数。
pub const RECENT_CAP: usize = 1000;
/// 1 人の著者が索引に占められる件数(1 人の連投で一覧を埋めさせない)。
pub const PER_AUTHOR_CAP: usize = 10;
/// 1 回の一覧で返す件数。
pub const RECENT_PAGE: usize = 50;
/// 投稿時刻の未来方向の許容(これより先の時刻の投稿は載せない — 先頭に居座らせない)。
pub const MAX_FUTURE_SECS: u64 = 300;
/// 公開オブジェクトの種別(kamelio_net::protocol::objkind と同じ値)。
pub mod kinds {
    pub const DEVICE_LIST: u64 = 2;
    pub const POST: u64 = 4;
    pub const ROOT_KEY: u64 = 5;
}
/// 投稿キーの長さ(著者 32 ‖ 端末 16 ‖ 連番 8)。
const POST_KEY_LEN: usize = 56;
/// 検索に使う本文の長さの上限(文字数。索引のメモリを有界にする)。
pub const SEARCH_TEXT_CHARS: usize = 600;
/// 検索語の長さの上限(文字数)。
pub const MAX_QUERY_CHARS: usize = 64;

/// 検索に使う本文(小文字にして先頭だけ)。投稿として読めなければ空。
pub fn search_text(post: &[u8]) -> String {
    SignedObject::<PublicPost>::decode_envelope(post)
        .map(|o| {
            o.payload
                .content
                .chars()
                .take(SEARCH_TEXT_CHARS)
                .collect::<String>()
                .to_lowercase()
        })
        .unwrap_or_default()
}

/// 投稿の署名を確かめる(掲載の希望は問わない)。キーと著者・端末・連番が合い、
/// 投稿時刻が未来すぎず、端末リスト(ルート鍵で署名・期限内)に載った端末の署名であること。
pub fn verify_post(
    key: &[u8],
    post: &[u8],
    root: &[u8],
    devices: &[u8],
    now: u64,
) -> Option<SignedObject<PublicPost>> {
    verify_post_with(key, post, &verify_devices(root, devices, now)?, now)
}

/// ルート鍵で確かめた端末リスト。著者ごとに 1 回だけ確かめ、同じ著者の多数の投稿の検証で
/// 使い回す(端末リストの署名の検証を投稿ごとに繰り返さない)。
#[derive(Clone)]
pub struct VerifiedDevices {
    author: [u8; 32],
    expires_at: u64,
    keys: Vec<([u8; 16], HybridVerifyingKey)>,
    /// 解除済み端末の過去投稿検証用の鍵と連番上限(`max_sequence_exclusive`)。
    retained_keys: Vec<([u8; 16], HybridVerifyingKey, u64)>,
}

impl VerifiedDevices {
    /// 端末リストの署名期限。
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// 端末リスト(`devices`)の署名ペイロードに書かれた期限(expires_at)。署名検証・
/// アカウント一致は行わない(検証キャッシュの文脈と失効判定用)。形式が読めなければ None。
pub fn device_list_payload_expiry(devices: &[u8]) -> Option<u64> {
    let list = SignedObject::<DeviceList>::decode_envelope(devices).ok()?;
    Some(list.payload.expires_at)
}

/// 端末リスト(`devices`)をルート鍵(`root`)で確かめる。期限切れ・別アカウントのものは None。
pub fn verify_devices(root: &[u8], devices: &[u8], now: u64) -> Option<VerifiedDevices> {
    let root_vk = HybridVerifyingKey::from_bytes(root).ok()?;
    let author = root_vk.key_id();
    let list = SignedObject::<DeviceList>::decode_envelope(devices).ok()?;
    list.verify(&root_vk).ok()?;
    if list.payload.account != author || now >= list.payload.expires_at {
        return None;
    }
    let keys = list
        .payload
        .devices
        .iter()
        .filter_map(|d| {
            Some((
                d.device_id,
                HybridVerifyingKey::from_bytes(&d.verify_key).ok()?,
            ))
        })
        .collect();
    let retained_keys = list
        .payload
        .retired_devices
        .iter()
        .filter(|r| r.max_sequence_exclusive > 0)
        .filter_map(|r| {
            Some((
                r.device_id,
                HybridVerifyingKey::from_bytes(&r.verify_key).ok()?,
                r.max_sequence_exclusive,
            ))
        })
        .collect();
    Some(VerifiedDevices {
        author,
        expires_at: list.payload.expires_at,
        keys,
        retained_keys,
    })
}

/// 確かめ済みの端末リストで投稿の署名とキーの対応を確かめる。
pub fn verify_post_with(
    key: &[u8],
    post: &[u8],
    devices: &VerifiedDevices,
    now: u64,
) -> Option<SignedObject<PublicPost>> {
    if key.len() != POST_KEY_LEN || now >= devices.expires_at {
        return None;
    }
    let obj = SignedObject::<PublicPost>::decode_envelope(post).ok()?;
    let p = &obj.payload;
    if key[..32] != p.author_id[..]
        || key[32..48] != p.device_id[..]
        || p.author_id != devices.author
    {
        return None;
    }
    let mut seq = [0u8; 8];
    seq.copy_from_slice(&key[48..]);
    let seq = u64::from_be_bytes(seq);
    if seq != p.device_sequence && Some(seq) != p.device_sequence.checked_add(1) {
        return None;
    }
    if p.created_at > now.saturating_add(MAX_FUTURE_SECS) {
        return None;
    }
    let vk = if let Some((_, vk)) = devices.keys.iter().find(|(id, _)| *id == p.device_id) {
        vk
    } else if let Some((_, vk, _max_seq)) =
        devices.retained_keys.iter().find(|(id, _, max_seq)| {
            *id == p.device_id && p.device_sequence < *max_seq
        })
    {
        vk
    } else {
        return None;
    };
    obj.verify(vk).ok()?;
    Some(obj)
}

/// 投稿として decode し、キー(著者 ‖ 端末 ‖ 連番)と payload の対応を確かめる。
/// 署名自体は確かめない。復帰候補の仕分けでは、結果の payload を反応検査にも使う。
pub(crate) fn decode_post_candidate(key: &[u8], post: &[u8]) -> Option<SignedObject<PublicPost>> {
    if key.len() != POST_KEY_LEN {
        return None;
    }
    let obj = SignedObject::<PublicPost>::decode_envelope(post).ok()?;
    let p = &obj.payload;
    // キーは 著者 ‖ 端末 ‖ 連番。連番は device_sequence(CLI)か +1(アプリ)。
    if key[..32] != p.author_id[..] || key[32..48] != p.device_id[..] {
        return None;
    }
    let mut seq = [0u8; 8];
    seq.copy_from_slice(&key[48..]);
    let seq = u64::from_be_bytes(seq);
    if seq != p.device_sequence && Some(seq) != p.device_sequence.checked_add(1) {
        return None;
    }
    Some(obj)
}

/// 掲載を希望する投稿を、署名を確かめる前に見分ける(安価な形式検査だけ)。
/// 戻り値は (著者, 投稿時刻)。
pub fn listed_candidate(key: &[u8], post: &[u8]) -> Option<([u8; 32], u64)> {
    let obj = decode_post_candidate(key, post)?;
    let p = &obj.payload;
    if p.visibility != LISTED_VISIBILITY {
        return None;
    }
    Some((p.author_id, p.created_at))
}

/// 掲載を希望する投稿の署名を確かめる。`root` は著者のルート鍵オブジェクト(ROOT_KEY)、
/// `devices` は端末リストのエンベロープ(どちらも同じノードに保管されているもの)。
/// 通れば (著者, 投稿時刻) を返す。
pub fn verify_listed(
    key: &[u8],
    post: &[u8],
    root: &[u8],
    devices: &[u8],
    now: u64,
) -> Option<([u8; 32], u64)> {
    // 署名の検証の前に安価な形式検査で落とす(端末リストの検証もしない)。
    listed_candidate(key, post)?;
    verify_listed_with(key, post, &verify_devices(root, devices, now)?, now)
}

/// 確かめ済みの端末リストで、掲載を希望する投稿を確かめる。
pub fn verify_listed_with(
    key: &[u8],
    post: &[u8],
    devices: &VerifiedDevices,
    now: u64,
) -> Option<([u8; 32], u64)> {
    let (author, created_at) = listed_candidate(key, post)?;
    verify_post_with(key, post, devices, now)?;
    Some((author, created_at))
}

/// 新しい順の索引。
#[derive(Default)]
pub struct RecentIndex {
    /// (投稿時刻, キー)。BTreeSet なので末尾が新しい。
    entries: BTreeSet<(u64, Vec<u8>)>,
    per_author: HashMap<[u8; 32], usize>,
    /// 検索に使う本文(キー → 小文字の本文の先頭)。
    texts: HashMap<Vec<u8>, String>,
}

impl RecentIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 載っているか。
    pub fn contains(&self, key: &[u8], created_at: u64) -> bool {
        self.entries.contains(&(created_at, key.to_vec()))
    }

    /// 確かめ済みの投稿を載せる。同じものは一度だけ。上限を超えたら古いものから外す
    /// (著者の上限に当たったら、その著者の最も古いものを外す)。
    pub fn insert(&mut self, key: &[u8], author: [u8; 32], created_at: u64) {
        self.insert_with_text(key, author, created_at, String::new());
    }

    /// `insert` と同じ。検索に使う本文(`search_text`)も覚える。
    pub fn insert_with_text(
        &mut self,
        key: &[u8],
        author: [u8; 32],
        created_at: u64,
        text: String,
    ) {
        // キーは必ず投稿キー(著者 32 ‖ 端末 16 ‖ 連番 8)。検証を通った投稿しか
        // ここに来ない設計だが、短いキーが入ると取り出し時のスライスで panic しうるので、
        // 索引の側でも形を確かめる(著者はキーの先頭と一致していること)。
        if key.len() != POST_KEY_LEN || key[..32] != author[..] {
            return;
        }
        let entry = (created_at, key.to_vec());
        if self.entries.contains(&entry) {
            return;
        }
        if self.per_author.get(&author).copied().unwrap_or(0) >= PER_AUTHOR_CAP {
            let Some(oldest) = self
                .entries
                .iter()
                .find(|(_, k)| k[..32] == author[..])
                .cloned()
            else {
                return;
            };
            if oldest >= entry {
                return;
            }
            self.remove(&oldest);
        }
        if self.entries.len() >= RECENT_CAP {
            let Some(oldest) = self.entries.iter().next().cloned() else {
                return;
            };
            if oldest >= entry {
                return;
            }
            self.remove(&oldest);
        }
        if !text.is_empty() {
            self.texts.insert(entry.1.clone(), text);
        }
        self.entries.insert(entry);
        *self.per_author.entry(author).or_insert(0) += 1;
    }

    fn remove(&mut self, entry: &(u64, Vec<u8>)) {
        if !self.entries.remove(entry) {
            return;
        }
        self.texts.remove(&entry.1);
        let mut author = [0u8; 32];
        author.copy_from_slice(&entry.1[..32]);
        if let Some(n) = self.per_author.get_mut(&author) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_author.remove(&author);
            }
        }
    }

    /// 新しい順に、`before`(時刻, キー)より古いものを返す。`keep` が偽のもの
    /// (消えた・拒否された投稿)は飛ばし、索引からも外す。
    pub fn page(
        &mut self,
        before: Option<&(u64, Vec<u8>)>,
        keep: impl FnMut(&[u8]) -> bool,
    ) -> Vec<(Vec<u8>, u64)> {
        self.search(before, "", keep)
    }

    /// `page` と同じ。`query`(小文字にして比べる)を本文に含むものだけを返す。
    /// 空の検索語はすべてに一致する。
    pub fn search(
        &mut self,
        before: Option<&(u64, Vec<u8>)>,
        query: &str,
        mut keep: impl FnMut(&[u8]) -> bool,
    ) -> Vec<(Vec<u8>, u64)> {
        let query = query.to_lowercase();
        let mut out = Vec::new();
        let mut gone = Vec::new();
        let iter: Box<dyn DoubleEndedIterator<Item = &(u64, Vec<u8>)>> = match before {
            Some(b) => Box::new(self.entries.range(..b.clone())),
            None => Box::new(self.entries.iter()),
        };
        for e in iter.rev() {
            if out.len() >= RECENT_PAGE {
                break;
            }
            if !query.is_empty() && !self.texts.get(&e.1).is_some_and(|t| t.contains(&query)) {
                continue;
            }
            if keep(&e.1) {
                out.push((e.1.clone(), e.0));
            } else {
                gone.push(e.clone());
            }
        }
        for g in gone {
            self.remove(&g);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(author: u8, seq: u64) -> Vec<u8> {
        let mut k = vec![author; 32];
        k.extend_from_slice(&[0u8; 16]);
        k.extend_from_slice(&seq.to_be_bytes());
        k
    }

    /// 投稿キーの形でないキー(短い・著者と合わない)は載せない — 取り出し時の
    /// スライスが panic しないように、索引の側でも形を確かめる。
    #[test]
    fn malformed_keys_are_rejected() {
        let mut idx = RecentIndex::new();
        idx.insert(&[1u8; 10], [1u8; 32], 100);
        idx.insert(&key(1, 0), [2u8; 32], 100);
        assert!(idx.is_empty());
        idx.insert(&key(1, 0), [1u8; 32], 100);
        assert_eq!(idx.len(), 1);
    }

    #[test]
    fn caps_and_paging() {
        let mut idx = RecentIndex::new();
        // 1 人の連投は著者の上限で古いものから外れる。
        for i in 0..(PER_AUTHOR_CAP as u64 + 5) {
            idx.insert(&key(1, i), [1u8; 32], 100 + i);
        }
        assert_eq!(idx.len(), PER_AUTHOR_CAP);
        // 上限に当たった著者の古い投稿は載らない。
        idx.insert(&key(1, 99), [1u8; 32], 1);
        assert_eq!(idx.len(), PER_AUTHOR_CAP);
        // 同じものは一度だけ。
        idx.insert(&key(1, 14), [1u8; 32], 114);
        assert_eq!(idx.len(), PER_AUTHOR_CAP);
        // 多数の著者で全体の上限。
        for a in 2..=250u8 {
            for s in 0..5 {
                idx.insert(&key(a, s), [a; 32], 1000 + a as u64 * 10 + s);
            }
        }
        assert_eq!(idx.len(), RECENT_CAP);
        // 新しい順のページング。
        let p1 = idx.page(None, |_| true);
        assert_eq!(p1.len(), RECENT_PAGE);
        assert!(p1.windows(2).all(|w| w[0].1 >= w[1].1));
        let last = p1.last().cloned().unwrap();
        let p2 = idx.page(Some(&(last.1, last.0.clone())), |_| true);
        assert!(p2.first().unwrap().1 <= last.1);
        assert!(!p2.iter().any(|x| p1.contains(x)));
        // keep が偽のものは外れる。
        let before = idx.len();
        let _ = idx.page(None, |k| k[0] != 250);
        assert_eq!(idx.len(), before - 5);
    }

    /// 署名つきの投稿・端末リスト・ルート鍵を作る。
    struct Author {
        acc: kamelio_core::account::Account,
        root: Vec<u8>,
        devices: Vec<u8>,
    }

    fn author(now: u64) -> Author {
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let root = acc.root().verifying_key().to_bytes();
        let list = acc.initial_device_list(now, 30 * 86400);
        let devices = SignedObject::sign(list, acc.root().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        Author { acc, root, devices }
    }

    fn post(a: &Author, seq: u64, at: u64, visibility: &str) -> (Vec<u8>, Vec<u8>) {
        post_refs(a, seq, at, visibility, Vec::new())
    }

    fn post_refs(
        a: &Author,
        seq: u64,
        at: u64,
        visibility: &str,
        refs: Vec<String>,
    ) -> (Vec<u8>, Vec<u8>) {
        let p = PublicPost {
            post_id: [seq as u8; 32],
            author_id: a.acc.account_id(),
            device_id: a.acc.device().device_id(),
            device_sequence: seq,
            previous_hash: [0u8; 32],
            created_at: at,
            visibility: visibility.into(),
            content: format!("post {seq}"),
            attachment_refs: refs,
            revision: 0,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let bytes = SignedObject::sign(p, a.acc.device().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        let mut key = a.acc.account_id().to_vec();
        key.extend_from_slice(&a.acc.device().device_id());
        key.extend_from_slice(&(seq + 1).to_be_bytes());
        (key, bytes)
    }

    /// 身元より先に届いていた反応の投稿も、身元が届いた後の取り込み直しで数に入る。
    #[test]
    fn reaction_backlog_after_identity() {
        let now = 1_800_000_000;
        let target = format!(
            "{}.{}.1.{}",
            "ab".repeat(32),
            "cd".repeat(16),
            "ef".repeat(32)
        );
        let tk = crate::reactions::node_key(&target).unwrap();
        let liker = author(now);
        let mut node = crate::MailboxNode::new();
        let put = |node: &mut crate::MailboxNode, kind: u64, key: &[u8], obj: Vec<u8>| {
            node.objects
                .put(kind, key, 1, obj, now + 86400, now)
                .unwrap();
        };
        // 反応の対象になる生きた投稿が保管されている。
        put(&mut node, kinds::POST, &tk, b"target".to_vec());
        let (k, p) = post_refs(&liker, 0, now - 10, "public", vec![format!("lk:{target}")]);
        put(&mut node, kinds::POST, &k, p);
        assert!(node.listed_backlog(&liker.acc.account_id(), now).is_none());
        put(
            &mut node,
            kinds::ROOT_KEY,
            &liker.acc.account_id(),
            liker.root.clone(),
        );
        put(
            &mut node,
            kinds::DEVICE_LIST,
            &liker.acc.account_id(),
            liker.devices.clone(),
        );
        let b = node.listed_backlog(&liker.acc.account_id(), now).unwrap();
        assert!(b.listed.is_empty());
        assert_eq!(b.reactions.len(), 1);
        for (k, p) in &b.reactions {
            let o = verify_post(k, p, &b.root, &b.devices, now).unwrap();
            node.reaction_apply(k, p, &o.payload, now, &b.root, &b.devices);
        }
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&tk), now)
                .first()
                .map(|x| x.1),
            Some(crate::reactions::pack(1, 0, 0))
        );
        // 同じキーの繰り返しは 1 回だけ答える(走査を重ねさせない)。
        assert_eq!(
            node.reaction_counts(&[tk.clone(), tk.clone(), tk], now)
                .len(),
            1
        );
        // 取り込み済みなので、次の取り込み直しの対象にならない。
        assert!(node
            .listed_backlog(&liker.acc.account_id(), now + 601)
            .is_none());
    }

    /// 身元より先に届いた反応が 1 回の上限より多いときは、間隔を待たずに続きを取り込む。
    #[test]
    fn reaction_backlog_continues_past_the_page_cap() {
        let now = 1_800_000_000;
        let liker = author(now);
        let acc = liker.acc.account_id();
        let mut node = crate::MailboxNode::new();
        let put = |node: &mut crate::MailboxNode, kind: u64, key: &[u8], obj: Vec<u8>| {
            node.objects
                .put(kind, key, 1, obj, now + 86400, now)
                .unwrap();
        };
        for i in 0..40u64 {
            let target = format!(
                "{}.{}.{}.{}",
                "ab".repeat(32),
                "cd".repeat(16),
                i + 1,
                "ef".repeat(32)
            );
            let (k, p) = post_refs(
                &liker,
                i,
                now - 100 + i,
                "public",
                vec![format!("lk:{target}")],
            );
            put(&mut node, kinds::POST, &k, p);
        }
        put(&mut node, kinds::ROOT_KEY, &acc, liker.root.clone());
        put(&mut node, kinds::DEVICE_LIST, &acc, liker.devices.clone());
        let mut sizes = Vec::new();
        while let Some(b) = node.listed_backlog(&acc, now) {
            sizes.push((b.reactions.len(), b.more));
            assert_eq!(node.backlog_more(&acc), b.more);
            for (k, p) in &b.reactions {
                let o = verify_post(k, p, &b.root, &b.devices, now).unwrap();
                node.reaction_apply(k, p, &o.payload, now, &b.root, &b.devices);
            }
            assert!(sizes.len() <= 3);
        }
        assert_eq!(sizes, vec![(16, true), (16, true), (8, false)]);
        assert!(!node.backlog_more(&acc));
    }

    /// 端末リストを変えた直後の取り込み直しは間隔の中でも数回は通し(ルート鍵 → 端末リストの
    /// 続けての公開)、それを超える入れ替えは間隔が明けるまで断る。未来の時刻の反応は候補にしない。
    #[test]
    fn backlog_allows_identity_burst_and_skips_future_reactions() {
        let now = 1_800_000_000;
        let target = format!(
            "{}.{}.1.{}",
            "ab".repeat(32),
            "cd".repeat(16),
            "ef".repeat(32)
        );
        let liker = author(now);
        let acc = liker.acc.account_id();
        let mut node = crate::MailboxNode::new();
        let put = |node: &mut crate::MailboxNode, kind: u64, key: &[u8], ver: u64, obj: Vec<u8>| {
            node.objects
                .put(kind, key, ver, obj, now + 86400, now)
                .unwrap();
        };
        let (kf, pf) = post_refs(
            &liker,
            1,
            now + MAX_FUTURE_SECS + 100,
            "public",
            vec![format!("lk:{target}")],
        );
        put(&mut node, kinds::POST, &kf, 1, pf);
        put(&mut node, kinds::ROOT_KEY, &acc, 1, liker.root.clone());
        put(
            &mut node,
            kinds::DEVICE_LIST,
            &acc,
            1,
            liker.devices.clone(),
        );
        // 未来の時刻の反応しか無い。
        assert!(node.listed_backlog(&acc, now).is_none());
        let (k, p) = post_refs(&liker, 0, now - 10, "public", vec![format!("lk:{target}")]);
        put(&mut node, kinds::POST, &k, 1, p);
        // 同じ端末リストでは 10 分は確かめ直さない。
        assert!(node.listed_backlog(&acc, now + 1).is_none());
        // 端末リストが変わったら、間隔の中でも 2 回までは取り込み直す。
        put(&mut node, kinds::DEVICE_LIST, &acc, 2, b"list-2".to_vec());
        let b = node.listed_backlog(&acc, now + 2).unwrap();
        assert_eq!(
            b.reactions
                .iter()
                .map(|(x, _)| x.clone())
                .collect::<Vec<_>>(),
            vec![k.clone()]
        );
        put(
            &mut node,
            kinds::DEVICE_LIST,
            &acc,
            3,
            liker.devices.clone(),
        );
        assert!(node.listed_backlog(&acc, now + 3).is_some());
        put(&mut node, kinds::DEVICE_LIST, &acc, 4, b"list-4".to_vec());
        assert!(node.listed_backlog(&acc, now + 4).is_none());
        // 間隔が明ければ取り込み直す。
        assert!(node.listed_backlog(&acc, now + 61).is_some());
    }

    /// 削除の印(版 2)は、著者が署名した削除の投稿を確かめた投稿にだけ置ける
    /// (第三者が他人の投稿を印で置き換えられない)。
    #[test]
    fn deletion_marker_requires_author_tombstone() {
        let now = 1_800_000_000;
        let a = author(now);
        let mut node = crate::MailboxNode::new();
        let exp = now + 86400;
        node.put_object(
            kinds::ROOT_KEY,
            &a.acc.account_id(),
            1,
            a.root.clone(),
            exp,
            now,
            true,
        )
        .unwrap();
        node.put_object(
            kinds::DEVICE_LIST,
            &a.acc.account_id(),
            1,
            a.devices.clone(),
            exp,
            now,
            false,
        )
        .unwrap();
        let (k0, p0) = post(&a, 0, now - 20, "public");
        node.put_object(kinds::POST, &k0, 1, p0, exp, now, true)
            .unwrap();
        assert_eq!(
            node.put_object(
                kinds::POST,
                &k0,
                2,
                b"kamelio-deleted".to_vec(),
                exp,
                now,
                true
            ),
            Err(crate::DeliveryError::ProofInvalid)
        );
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let target = format!(
            "{}.{}.1.{}",
            hex(&a.acc.account_id()),
            hex(&a.acc.device().device_id()),
            hex(&[0u8; 32])
        );
        let (k1, p1) = post_refs(&a, 1, now - 10, "public", vec![format!("dl:{target}")]);
        node.put_object(kinds::POST, &k1, 1, p1.clone(), exp, now, true)
            .unwrap();
        let o = verify_post(&k1, &p1, &a.root, &a.devices, now).unwrap();
        node.reaction_apply(&k1, &p1, &o.payload, now, &a.root, &a.devices);
        node.put_object(
            kinds::POST,
            &k0,
            2,
            b"kamelio-deleted".to_vec(),
            exp,
            now,
            true,
        )
        .unwrap();
        // 再起動などで削除の索引から外れても、保管中の同じ印の再 put(期限の延長)は受け付ける。
        let mut fresh = crate::MailboxNode::new();
        fresh
            .objects
            .put(kinds::POST, &k0, 2, b"kamelio-deleted".to_vec(), exp, now)
            .unwrap();
        fresh
            .put_object(
                kinds::POST,
                &k0,
                2,
                b"kamelio-deleted".to_vec(),
                exp + 10,
                now,
                true,
            )
            .unwrap();
        assert_eq!(
            fresh.objects.stored(kinds::POST, &k0).map(|o| o.expires_at),
            Some(exp + 10)
        );
        // 別の中身の版 3 は確かめが要る。
        assert_eq!(
            fresh.put_object(kinds::POST, &k0, 3, b"other".to_vec(), exp, now, true),
            Err(crate::DeliveryError::ProofInvalid)
        );
        // 著者が削除した投稿でも、印以外の中身を大きな版で置いてキーを乗っ取ることはできない。
        assert_eq!(
            node.put_object(
                kinds::POST,
                &k0,
                u64::MAX,
                b"other".to_vec(),
                exp,
                now,
                true
            ),
            Err(crate::DeliveryError::ProofInvalid)
        );
        // 印の版はノードが決める(大きな版を渡されても上げない)。延長は期限だけ。
        node.put_object(
            kinds::POST,
            &k0,
            u64::MAX,
            b"kamelio-deleted".to_vec(),
            exp + 20,
            now,
            true,
        )
        .unwrap();
        assert_eq!(
            node.objects
                .stored(kinds::POST, &k0)
                .map(|o| (o.version, o.expires_at)),
            Some((2, exp + 20))
        );
    }

    /// 以前の無認証の再 put で版が上がった投稿: 同じ内容の版 1 の再 put で版 1 に戻り、
    /// 著者の削除を確かめた後は版に関係なく削除の印で置き換えられる。
    #[test]
    fn legacy_raised_versions_are_normalized_and_deletable() {
        let now = 1_800_000_000;
        let a = author(now);
        let mut node = crate::MailboxNode::new();
        let exp = now + 86400;
        node.put_object(
            kinds::ROOT_KEY,
            &a.acc.account_id(),
            1,
            a.root.clone(),
            exp,
            now,
            true,
        )
        .unwrap();
        node.put_object(
            kinds::DEVICE_LIST,
            &a.acc.account_id(),
            1,
            a.devices.clone(),
            exp,
            now,
            false,
        )
        .unwrap();
        let (k0, p0) = post(&a, 0, now - 20, "public");
        // 版 0 の投稿は受け付けない(先に版 0 で置かれると著者の版 1 が延長扱いになり載らない)。
        assert_eq!(
            node.put_object(kinds::POST, &k0, 0, p0.clone(), exp, now, true),
            Err(crate::DeliveryError::ProofInvalid)
        );
        // 以前のノードが版 0 で受け付けていた投稿も、同じ内容の版 1 の再 put で版 1 に戻る。
        node.objects
            .put(kinds::POST, &k0, 0, p0.clone(), exp, now)
            .unwrap();
        node.put_object(kinds::POST, &k0, 1, p0.clone(), exp, now, true)
            .unwrap();
        assert_eq!(
            node.objects.stored(kinds::POST, &k0).map(|o| o.version),
            Some(1)
        );
        // 以前のノードが版 99 まで上げていた状態。
        node.objects.restore_meta(kinds::POST, &k0, 99, exp);
        node.put_object(kinds::POST, &k0, 1, p0.clone(), exp, now, true)
            .unwrap();
        assert_eq!(
            node.objects.stored(kinds::POST, &k0).map(|o| o.version),
            Some(1)
        );
        // もう一度版を上げられていても、削除を確かめた後は印で置き換わる。
        node.objects.restore_meta(kinds::POST, &k0, 99, exp);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let target = format!(
            "{}.{}.1.{}",
            hex(&a.acc.account_id()),
            hex(&a.acc.device().device_id()),
            hex(&[0u8; 32])
        );
        let (k1, p1) = post_refs(&a, 1, now - 10, "public", vec![format!("dl:{target}")]);
        node.put_object(kinds::POST, &k1, 1, p1.clone(), exp, now, true)
            .unwrap();
        let o = verify_post(&k1, &p1, &a.root, &a.devices, now).unwrap();
        node.reaction_apply(&k1, &p1, &o.payload, now, &a.root, &a.devices);
        // 最大の版の投稿で印の put が失敗したら、保管中の版は元のまま(ジャーナルと食い違わない)。
        node.objects.restore_meta(kinds::POST, &k0, u64::MAX, exp);
        assert!(node
            .put_object(
                kinds::POST,
                &k0,
                2,
                b"kamelio-deleted".to_vec(),
                now,
                now,
                true
            )
            .is_err());
        assert_eq!(
            node.objects.stored(kinds::POST, &k0).map(|o| o.version),
            Some(u64::MAX)
        );
        node.put_object(
            kinds::POST,
            &k0,
            2,
            b"kamelio-deleted".to_vec(),
            exp,
            now,
            true,
        )
        .unwrap();
        assert_eq!(
            node.objects
                .stored(kinds::POST, &k0)
                .map(|o| o.object.clone()),
            Some(b"kamelio-deleted".to_vec())
        );
        // 削除した投稿の元の中身を版 1 で置き直しても戻らない。
        assert!(node
            .put_object(kinds::POST, &k0, 1, p0, exp, now, true)
            .is_err());
    }

    #[test]
    fn verify_listed_checks_signature_marker_and_time() {
        let now = 1_800_000_000;
        let a = author(now);
        let b = author(now);
        let (k, p) = post(&a, 0, now, LISTED_VISIBILITY);
        assert_eq!(
            verify_listed(&k, &p, &a.root, &a.devices, now),
            Some((a.acc.account_id(), now))
        );
        // 掲載を選んでいない投稿は載らない。
        let (k2, p2) = post(&a, 1, now, "public");
        assert!(verify_listed(&k2, &p2, &a.root, &a.devices, now).is_none());
        // 未来の時刻は載らない。
        let (k3, p3) = post(&a, 2, now + MAX_FUTURE_SECS + 1, LISTED_VISIBILITY);
        assert!(verify_listed(&k3, &p3, &a.root, &a.devices, now).is_none());
        // 別のアカウントの鍵・端末リストでは通らない。
        assert!(verify_listed(&k, &p, &b.root, &b.devices, now).is_none());
        assert!(verify_listed(&k, &p, &a.root, &b.devices, now).is_none());
        // キーの連番が合わないものは載らない。
        let mut bad = k.clone();
        bad[55] ^= 0x40;
        assert!(verify_listed(&bad, &p, &a.root, &a.devices, now).is_none());
        // 期限切れの端末リストでは通らない。
        assert!(verify_listed(&k, &p, &a.root, &a.devices, now + 31 * 86400).is_none());
    }

    #[test]
    fn retired_device_posts_verify_only_below_retirement_sequence() {
        let now = 1_800_000_000;
        let a = author(now);
        let mut list = a.acc.initial_device_list(now, 30 * 86400);
        let entry = list.devices.remove(0);
        list.retired_devices
            .push(kamelio_core::objects::RetiredDevice {
                device_id: entry.device_id,
                verify_key: entry.verify_key,
                max_sequence_exclusive: 2,
                retired_at: now,
            });
        let devices = SignedObject::sign(list, a.acc.root().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();

        let (k0, p0) = post(&a, 0, now - 10, LISTED_VISIBILITY);
        let (k1, p1) = post(&a, 1, now - 5, LISTED_VISIBILITY);
        let (k2, p2) = post(&a, 2, now - 1, LISTED_VISIBILITY);
        assert!(verify_listed(&k0, &p0, &a.root, &devices, now).is_some());
        assert!(verify_listed(&k1, &p1, &a.root, &devices, now).is_some());
        assert!(verify_listed(&k2, &p2, &a.root, &devices, now).is_none());
        let verified = verify_devices(&a.root, &devices, now).unwrap();
        assert!(verify_post_with(&k0, &p0, &verified, now).is_some());
        assert!(verify_post_with(&k2, &p2, &verified, now).is_none());
    }

    #[test]
    fn rebuild_is_not_starved_by_one_author_and_checks_content() {
        let now = 1_800_000_000;
        let mut node = crate::MailboxNode::new();
        let put = |node: &mut crate::MailboxNode, kind: u64, key: &[u8], obj: Vec<u8>| {
            node.objects
                .put(kind, key, 1, obj, now + 86400, now)
                .unwrap();
        };
        // 連投する著者(未来の時刻を含む)と、普通の著者。
        let spam = author(now);
        let normal = author(now);
        for a in [&spam, &normal] {
            put(
                &mut node,
                kinds::ROOT_KEY,
                &a.acc.account_id(),
                a.root.clone(),
            );
            put(
                &mut node,
                kinds::DEVICE_LIST,
                &a.acc.account_id(),
                a.devices.clone(),
            );
        }
        for i in 0..30 {
            let (k, p) = post(&spam, i, now + 3600 - i, LISTED_VISIBILITY);
            put(&mut node, kinds::POST, &k, p);
            let (k, p) = post(&spam, 100 + i, now - i, LISTED_VISIBILITY);
            put(&mut node, kinds::POST, &k, p);
        }
        let (nk, np) = post(&normal, 0, now - 1000, LISTED_VISIBILITY);
        put(&mut node, kinds::POST, &nk, np.clone());
        node.rebuild_recent(now);
        let list = node.list_recent(None, now);
        assert_eq!(list.len(), PER_AUTHOR_CAP + 1);
        assert!(list.iter().any(|(k, _)| *k == nk));
        assert!(list.iter().all(|(_, at)| *at <= now));
        // 版の上がった投稿(以前の無認証の再 put)は候補にせず、著者の枠を使わせない。
        let mut raised = Vec::new();
        for i in 0..PER_AUTHOR_CAP as u64 {
            let (k, _) = post(&spam, 100 + i, now - i, LISTED_VISIBILITY);
            node.objects.restore_meta(kinds::POST, &k, 99, now + 86400);
            raised.push(k);
        }
        node.rebuild_recent(now);
        let list = node.list_recent(None, now);
        assert_eq!(list.len(), PER_AUTHOR_CAP + 1);
        assert!(list.iter().all(|(k, _)| !raised.contains(k)));
        // 身元が投稿より後に届いても、取り込み直しで載る(同じ端末リストでは繰り返さない)。
        let late = author(now);
        let mut late_node = crate::MailboxNode::new();
        let mut late_keys = Vec::new();
        for i in 0..12 {
            let (k, p) = post(&late, i, now - 100 + i, LISTED_VISIBILITY);
            put(&mut late_node, kinds::POST, &k, p);
            late_keys.push(k);
        }
        assert!(late_node
            .listed_backlog(&late.acc.account_id(), now)
            .is_none());
        put(
            &mut late_node,
            kinds::ROOT_KEY,
            &late.acc.account_id(),
            late.root.clone(),
        );
        put(
            &mut late_node,
            kinds::DEVICE_LIST,
            &late.acc.account_id(),
            late.devices.clone(),
        );
        let crate::node::ListedBacklog {
            root,
            devices,
            listed: backlog,
            reactions,
            ..
        } = late_node
            .listed_backlog(&late.acc.account_id(), now)
            .unwrap();
        assert!(reactions.is_empty());
        assert_eq!(backlog.len(), PER_AUTHOR_CAP);
        assert_eq!(backlog[0].0, late_keys[11]); // 新しい順
        for (k, p) in &backlog {
            let (a, at) = verify_listed(k, p, &root, &devices, now).unwrap();
            late_node.recent_insert(k, p, a, at, now, &root, &devices);
        }
        assert_eq!(late_node.list_recent(None, now).len(), PER_AUTHOR_CAP);
        assert!(late_node
            .listed_backlog(&late.acc.account_id(), now + 1)
            .is_none());

        // 確かめられなかった投稿は、同じ端末リストでは取り込み直しの対象にしない
        // (第三者が著者の接頭辞に置いた偽物で枠を毎回使わせない)。
        let forger = author(now);
        let forged = PublicPost {
            post_id: [50; 32],
            author_id: late.acc.account_id(),
            device_id: late.acc.device().device_id(),
            device_sequence: 50,
            previous_hash: [0u8; 32],
            created_at: now - 1,
            visibility: LISTED_VISIBILITY.into(),
            content: "forged".into(),
            attachment_refs: Vec::new(),
            revision: 0,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let fp = SignedObject::sign(forged, forger.acc.device().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        let mut fake_key = late.acc.account_id().to_vec();
        fake_key.extend_from_slice(&late.acc.device().device_id());
        fake_key.extend_from_slice(&51u64.to_be_bytes());
        put(&mut late_node, kinds::POST, &fake_key, fp);
        let b = late_node
            .listed_backlog(&late.acc.account_id(), now + 601)
            .unwrap();
        assert!(b.listed.iter().any(|(k, _)| *k == fake_key));
        late_node.backlog_rejected(
            &late.acc.account_id(),
            b.fingerprint,
            vec![fake_key.clone()],
        );
        let again = late_node.listed_backlog(&late.acc.account_id(), now + 1202);
        assert!(again.is_none_or(|b| b.listed.iter().all(|(k, _)| *k != fake_key)));

        // 検証した中身と保管中の中身が違えば載せない。
        let mut idx_node = crate::MailboxNode::new();
        let (k, p) = post(&normal, 1, now, LISTED_VISIBILITY);
        put(
            &mut idx_node,
            kinds::ROOT_KEY,
            &normal.acc.account_id(),
            normal.root.clone(),
        );
        put(
            &mut idx_node,
            kinds::DEVICE_LIST,
            &normal.acc.account_id(),
            normal.devices.clone(),
        );
        put(&mut idx_node, kinds::POST, &k, p);
        idx_node.recent_insert(
            &k,
            &np,
            normal.acc.account_id(),
            now,
            now,
            &normal.root,
            &normal.devices,
        );
        assert!(idx_node.list_recent(None, now).is_empty());
    }

    #[test]
    fn candidate_rejects_malformed() {
        assert!(listed_candidate(&[0u8; 10], b"x").is_none());
        assert!(listed_candidate(&key(1, 0), b"not cbor").is_none());
    }
    /// 隔離中に再起動(索引の再構築)を挟んでも、拒否解除で「みんなの投稿」と
    /// 反応の索引へ戻る。ジャーナル再生時点では隔離中の投稿は索引に入らないため、
    /// 解除時に対象の投稿だけを検証し直す経路の回帰テスト。
    #[test]
    fn unquarantine_reindexes_recent_and_reactions_after_restart() {
        let now = 1_800_000_000;
        let a = author(now);
        let acc = a.acc.account_id();
        let exp = now + 86400;
        let (listed_key, listed_post) = post(&a, 0, now - 20, LISTED_VISIBILITY);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        // post(seq=0) のキー連番は seq+1 = 1。post_id は helper の [0;32]。
        let target_ref = format!(
            "{}.{}.1.{}",
            hex(&acc),
            hex(&a.acc.device().device_id()),
            hex(&[0u8; 32])
        );
        let (react_key, react_post) =
            post_refs(&a, 1, now - 10, "public", vec![format!("lk:{target_ref}")]);
        let nonce = u64::from_le_bytes(kamelio_crypto::rng::random_bytes::<8>());
        let path = std::env::temp_dir().join(format!(
            "kamelio-reindex-{}-{nonce}.bin",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        {
            let mut node = crate::journal::open_node(&path, now).unwrap();
            node.put_object(kinds::ROOT_KEY, &acc, 1, a.root.clone(), exp, now, true)
                .unwrap();
            node.put_object(
                kinds::DEVICE_LIST,
                &acc,
                1,
                a.devices.clone(),
                exp,
                now,
                false,
            )
            .unwrap();
            node.put_object(kinds::POST, &listed_key, 1, listed_post, exp, now, true)
                .unwrap();
            node.put_object(kinds::POST, &react_key, 1, react_post, exp, now, true)
                .unwrap();
            let _restored = node.set_denied_prefixes(vec![acc.to_vec()], now);
        }
        let mut node = crate::journal::open_node(&path, now + 1).unwrap();
        // NodeServer::new と同じく、再生後の保管状態から索引を作り直す。
        node.rebuild_recent(now + 1);
        node.rebuild_reactions(now + 1);
        assert!(node.list_recent(None, now + 1).is_empty());
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&listed_key), now + 1)[0].1,
            0
        );

        let restored = node.set_denied_prefixes(Vec::new(), now + 1);
        assert_eq!(restored.len(), 2);
        // 拒否リストの適用自体(ノードロック内)では署名検証も索引への投入もしない。
        assert!(node.list_recent(None, now + 1).is_empty());
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&listed_key), now + 1)[0].1,
            0
        );
        // サーバ/埋め込みノードのヘルパーと同じく、材料を集めた後でロックの外に相当する
        // 段階として署名を確かめ、再検査つきの投入メソッドで索引へ戻す。
        for group in node.restored_backlog(&restored, now + 1) {
            let devices = verify_devices(&group.root, &group.devices, now + 1).unwrap();
            for post in group.posts {
                let obj = verify_post_with(&post.key, &post.object, &devices, now + 1).unwrap();
                if let Some((author, created_at)) = post.listed {
                    node.recent_insert(
                        &post.key,
                        &post.object,
                        author,
                        created_at,
                        now + 1,
                        &group.root,
                        &group.devices,
                    );
                }
                if post.reacts {
                    node.reaction_apply(
                        &post.key,
                        &post.object,
                        &obj.payload,
                        now + 1,
                        &group.root,
                        &group.devices,
                    );
                }
            }
        }
        assert!(node
            .list_recent(None, now + 1)
            .iter()
            .any(|(k, _)| *k == listed_key));
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&listed_key), now + 1)[0].1,
            crate::reactions::pack(1, 0, 0)
        );
        drop(node);
        let _ = std::fs::remove_file(&path);
    }

    /// 解除の再走査は件数を区切り、既に索引へ入っている投稿は検証対象から外す。
    #[test]
    fn restored_backlog_is_capped_and_skips_indexed_posts() {
        let now = 1_800_000_000;
        let a = author(now);
        let acc = a.acc.account_id();
        let mut node = crate::MailboxNode::new();
        let exp = now + 86400;
        node.objects
            .put(kinds::ROOT_KEY, &acc, 1, a.root.clone(), exp, now)
            .unwrap();
        node.objects
            .put(kinds::DEVICE_LIST, &acc, 1, a.devices.clone(), exp, now)
            .unwrap();
        let total = crate::node::RESTORED_REINDEX_CAP + 1;
        for i in 0..total as u64 {
            let (key, post) = post(&a, i, now - i, LISTED_VISIBILITY);
            node.objects
                .put(kinds::POST, &key, 1, post, exp, now)
                .unwrap();
        }
        let _restored = node.set_denied_prefixes(vec![acc.to_vec()], now);
        let restored = node.set_denied_prefixes(Vec::new(), now + 1);
        assert_eq!(restored.len(), total);

        let groups = node.restored_backlog(&restored, now + 1);
        let posts: Vec<_> = groups.iter().flat_map(|g| g.posts.iter()).collect();
        assert_eq!(posts.len(), crate::node::RESTORED_REINDEX_CAP);
        let first = posts[0];
        let (author_id, created_at) = first.listed.unwrap();
        node.recent_insert(
            &first.key,
            &first.object,
            author_id,
            created_at,
            now + 1,
            &a.root,
            &a.devices,
        );

        let groups = node.restored_backlog(&restored, now + 1);
        let keys: Vec<_> = groups
            .iter()
            .flat_map(|g| g.posts.iter().map(|p| &p.key))
            .collect();
        assert_eq!(keys.len(), crate::node::RESTORED_REINDEX_CAP);
        assert!(!keys.contains(&&first.key));
    }

    /// 復帰候補の 64 件は著者ごとに新しい順で選び、著者間を round robin で回す。
    /// 未来すぎる投稿と live な身元の無い著者は、枠を消費する前に外す。
    #[test]
    fn restored_backlog_is_newest_first_and_round_robin() {
        let now = 1_800_000_000;
        let a = author(now);
        let b = author(now + 1);
        let missing = author(now + 2);
        let mut node = crate::MailboxNode::new();
        let exp = now + 86400;
        for x in [&a, &b] {
            let acc = x.acc.account_id();
            node.objects
                .put(kinds::ROOT_KEY, &acc, 1, x.root.clone(), exp, now)
                .unwrap();
            node.objects
                .put(kinds::DEVICE_LIST, &acc, 1, x.devices.clone(), exp, now)
                .unwrap();
        }
        let mut keys = Vec::new();
        let mut newest = std::collections::HashMap::new();
        for x in [&a, &b] {
            for i in 0..40u64 {
                let (key, post) = post(x, i, now - 100 + i, LISTED_VISIBILITY);
                if i == 39 {
                    newest.insert(x.acc.account_id(), key.clone());
                }
                node.objects
                    .put(kinds::POST, &key, 1, post, exp, now)
                    .unwrap();
                keys.push(key);
            }
        }
        // 未来すぎる時刻は検証枠を使わせずに外す。
        let (future_key, future_post) =
            post(&a, 100, now + MAX_FUTURE_SECS + 10, LISTED_VISIBILITY);
        node.objects
            .put(kinds::POST, &future_key, 1, future_post, exp, now)
            .unwrap();
        keys.push(future_key.clone());
        // live な ROOT_KEY/DEVICE_LIST の無い著者も外す。
        let (missing_key, missing_post) = post(&missing, 0, now - 10, LISTED_VISIBILITY);
        node.objects
            .put(kinds::POST, &missing_key, 1, missing_post, exp, now)
            .unwrap();
        keys.push(missing_key.clone());

        let groups = node.restored_backlog(&keys, now);
        assert_eq!(groups.len(), 2);
        let selected: Vec<_> = groups.iter().flat_map(|g| g.posts.iter()).collect();
        assert_eq!(selected.len(), crate::node::RESTORED_REINDEX_CAP);
        assert!(!selected.iter().any(|p| p.key == future_key));
        assert!(!selected.iter().any(|p| p.key == missing_key));
        for group in &groups {
            assert_eq!(group.posts.len(), crate::node::RESTORED_REINDEX_CAP / 2);
            let first_author: [u8; 32] = group.posts[0].key[..32].try_into().unwrap();
            assert_eq!(group.posts[0].key, newest[&first_author]);
            let times: Vec<u64> = group.posts.iter().map(|p| p.listed.unwrap().1).collect();
            assert!(times.windows(2).all(|w| w[0] >= w[1]));
        }
    }

    /// 検証に使ったルート鍵・端末リストの bytes が投入までに差し替わっていたら、
    /// 投稿索引にも反応索引にも入れない。現行保管物に戻れば投入できる。
    #[test]
    fn insertion_rechecks_verification_identity_bytes() {
        let now = 1_800_000_000;
        let a = author(now);
        let acc = a.acc.account_id();
        let mut node = crate::MailboxNode::new();
        let exp = now + 86400;
        node.objects
            .put(kinds::ROOT_KEY, &acc, 1, a.root.clone(), exp, now)
            .unwrap();
        node.objects
            .put(kinds::DEVICE_LIST, &acc, 1, a.devices.clone(), exp, now)
            .unwrap();
        let target = format!(
            "{}.{}.1.{}",
            "ab".repeat(32),
            "cd".repeat(16),
            "ef".repeat(32)
        );
        let target_key = crate::reactions::node_key(&target).unwrap();
        // 反応の対象になる生きた投稿が保管されている。
        node.objects
            .put(kinds::POST, &target_key, 1, b"target".to_vec(), exp, now)
            .unwrap();
        let (key, post_bytes) = post_refs(
            &a,
            0,
            now - 10,
            LISTED_VISIBILITY,
            vec![format!("lk:{target}")],
        );
        node.objects
            .put(kinds::POST, &key, 1, post_bytes.clone(), exp, now)
            .unwrap();
        let obj = verify_post(&key, &post_bytes, &a.root, &a.devices, now).unwrap();
        let (_, created_at) = listed_candidate(&key, &post_bytes).unwrap();

        // 端末リストが差し替わった: 同じ検証結果で投入してはいけない。
        node.objects
            .put(
                kinds::DEVICE_LIST,
                &acc,
                2,
                b"replacement".to_vec(),
                exp,
                now,
            )
            .unwrap();
        node.recent_insert(&key, &post_bytes, acc, created_at, now, &a.root, &a.devices);
        node.reaction_apply(&key, &post_bytes, &obj.payload, now, &a.root, &a.devices);
        assert!(node.list_recent(None, now).is_empty());
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&target_key), now)[0].1,
            0
        );

        // 現行保管物が検証に使った bytes へ戻れば投入できる。
        node.objects
            .put(kinds::DEVICE_LIST, &acc, 3, a.devices.clone(), exp, now)
            .unwrap();
        node.recent_insert(&key, &post_bytes, acc, created_at, now, &a.root, &a.devices);
        node.reaction_apply(&key, &post_bytes, &obj.payload, now, &a.root, &a.devices);
        assert_eq!(node.list_recent(None, now).len(), 1);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&target_key), now)[0].1,
            crate::reactions::pack(1, 0, 0)
        );

        // ルート鍵の差し替えも同じく阻止する(2 件目で確かめる)。
        let (key2, post2) = post(&a, 1, now - 5, LISTED_VISIBILITY);
        node.objects
            .put(kinds::POST, &key2, 1, post2.clone(), exp, now)
            .unwrap();
        node.objects
            .put(kinds::ROOT_KEY, &acc, 2, b"other-root".to_vec(), exp, now)
            .unwrap();
        node.recent_insert(&key2, &post2, acc, now - 5, now, &a.root, &a.devices);
        assert_eq!(node.list_recent(None, now).len(), 1);
    }

    /// 起動時の再構築では、隔離中の投稿を候補数・著者枠・署名検証枠に数えない。
    #[test]
    fn rebuild_recent_does_not_spend_candidate_budget_on_quarantined_posts() {
        let now = 1_800_000_000;
        let a = author(now);
        let acc = a.acc.account_id();
        let mut node = crate::MailboxNode::new();
        let exp = now + 86400;
        node.objects
            .put(kinds::ROOT_KEY, &acc, 1, a.root.clone(), exp, now)
            .unwrap();
        node.objects
            .put(kinds::DEVICE_LIST, &acc, 1, a.devices.clone(), exp, now)
            .unwrap();
        // 新しい 10 件をジャーナル再生後の状態(隔離フラグだけが残り、実行時の
        // 拒否ルールは空)にする。これらが著者枠を使うと、古い非隔離の 1 件が
        // 候補から落ちる。
        for i in 0..PER_AUTHOR_CAP as u64 {
            let (key, post) = post(&a, i, now - i, LISTED_VISIBILITY);
            node.objects
                .put(kinds::POST, &key, 1, post, exp, now)
                .unwrap();
            node.objects.restore_quarantine(kinds::POST, &key, true);
        }
        let (valid_key, valid_post) = post(&a, 100, now - 1000, LISTED_VISIBILITY);
        node.objects
            .put(kinds::POST, &valid_key, 1, valid_post, exp, now)
            .unwrap();
        node.rebuild_recent(now);
        assert!(node
            .list_recent(None, now)
            .iter()
            .any(|(key, _)| *key == valid_key));
    }
}
