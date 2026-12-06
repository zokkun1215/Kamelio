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

/// 掲載を希望する投稿を、署名を確かめる前に見分ける(安価な形式検査だけ)。
/// 戻り値は (著者, 投稿時刻)。
pub fn listed_candidate(key: &[u8], post: &[u8]) -> Option<([u8; 32], u64)> {
    if key.len() != POST_KEY_LEN {
        return None;
    }
    let obj = SignedObject::<PublicPost>::decode_envelope(post).ok()?;
    let p = &obj.payload;
    if p.visibility != LISTED_VISIBILITY {
        return None;
    }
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
    let (author, created_at) = listed_candidate(key, post)?;
    if created_at > now.saturating_add(MAX_FUTURE_SECS) {
        return None;
    }
    let root_vk = HybridVerifyingKey::from_bytes(root).ok()?;
    if root_vk.key_id() != author {
        return None;
    }
    let list = SignedObject::<DeviceList>::decode_envelope(devices).ok()?;
    list.verify(&root_vk).ok()?;
    if list.payload.account != author || now >= list.payload.expires_at {
        return None;
    }
    let obj = SignedObject::<PublicPost>::decode_envelope(post).ok()?;
    let entry = list
        .payload
        .devices
        .iter()
        .find(|d| d.device_id == obj.payload.device_id)?;
    let vk = HybridVerifyingKey::from_bytes(&entry.verify_key).ok()?;
    obj.verify(&vk).ok()?;
    Some((author, created_at))
}

/// 新しい順の索引。
#[derive(Default)]
pub struct RecentIndex {
    /// (投稿時刻, キー)。BTreeSet なので末尾が新しい。
    entries: BTreeSet<(u64, Vec<u8>)>,
    per_author: HashMap<[u8; 32], usize>,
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
        self.entries.insert(entry);
        *self.per_author.entry(author).or_insert(0) += 1;
    }

    fn remove(&mut self, entry: &(u64, Vec<u8>)) {
        if !self.entries.remove(entry) {
            return;
        }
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
        mut keep: impl FnMut(&[u8]) -> bool,
    ) -> Vec<(Vec<u8>, u64)> {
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
        let p = PublicPost {
            post_id: [seq as u8; 32],
            author_id: a.acc.account_id(),
            device_id: a.acc.device().device_id(),
            device_sequence: seq,
            previous_hash: [0u8; 32],
            created_at: at,
            visibility: visibility.into(),
            content: format!("post {seq}"),
            attachment_refs: Vec::new(),
            revision: 0,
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

    #[test]
    fn verify_listed_checks_signature_marker_and_time() {
        let now = 1_800_000_000;
        let a = author(now);
        let b = author(now);
        let (k, p) = post(&a, 0, now, LISTED_VISIBILITY);
        assert_eq!(verify_listed(&k, &p, &a.root, &a.devices, now), Some((a.acc.account_id(), now)));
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
    fn rebuild_is_not_starved_by_one_author_and_checks_content() {
        let now = 1_800_000_000;
        let mut node = crate::MailboxNode::new();
        let put = |node: &mut crate::MailboxNode, kind: u64, key: &[u8], obj: Vec<u8>| {
            node.objects.put(kind, key, 1, obj, now + 86400, now).unwrap();
        };
        // 連投する著者(未来の時刻を含む)と、普通の著者。
        let spam = author(now);
        let normal = author(now);
        for a in [&spam, &normal] {
            put(&mut node, kinds::ROOT_KEY, &a.acc.account_id(), a.root.clone());
            put(&mut node, kinds::DEVICE_LIST, &a.acc.account_id(), a.devices.clone());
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
        // 身元が投稿より後に届いても、取り込み直しで載る(同じ端末リストでは繰り返さない)。
        let late = author(now);
        let mut late_node = crate::MailboxNode::new();
        let mut late_keys = Vec::new();
        for i in 0..12 {
            let (k, p) = post(&late, i, now - 100 + i, LISTED_VISIBILITY);
            put(&mut late_node, kinds::POST, &k, p);
            late_keys.push(k);
        }
        assert!(late_node.listed_backlog(&late.acc.account_id(), now).is_none());
        put(&mut late_node, kinds::ROOT_KEY, &late.acc.account_id(), late.root.clone());
        put(&mut late_node, kinds::DEVICE_LIST, &late.acc.account_id(), late.devices.clone());
        let (root, devices, backlog) = late_node.listed_backlog(&late.acc.account_id(), now).unwrap();
        assert_eq!(backlog.len(), PER_AUTHOR_CAP);
        assert_eq!(backlog[0].0, late_keys[11]); // 新しい順
        for (k, p) in &backlog {
            let (a, at) = verify_listed(k, p, &root, &devices, now).unwrap();
            late_node.recent_insert(k, p, a, at, now);
        }
        assert_eq!(late_node.list_recent(None, now).len(), PER_AUTHOR_CAP);
        assert!(late_node.listed_backlog(&late.acc.account_id(), now + 1).is_none());

        // 検証した中身と保管中の中身が違えば載せない。
        let mut idx_node = crate::MailboxNode::new();
        let (k, p) = post(&normal, 1, now, LISTED_VISIBILITY);
        put(&mut idx_node, kinds::POST, &k, p);
        idx_node.recent_insert(&k, &np, normal.acc.account_id(), now, now);
        assert!(idx_node.list_recent(None, now).is_empty());
    }

    #[test]
    fn candidate_rejects_malformed() {
        assert!(listed_candidate(&[0u8; 10], b"x").is_none());
        assert!(listed_candidate(&key(1, 0), b"not cbor").is_none());
    }
}
