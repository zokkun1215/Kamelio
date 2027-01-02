//! 反応の数の索引 — いいね・リポスト・返信を、ノードが署名を確かめた投稿から数える。
//!
//! 反応(いいね・リポスト・返信)は投稿の参照欄に `lk:` `rp:` `re:` などとして載る
//! (取り消しは `ul:` `ur:`、投稿の削除は `dl:`)。ノードは put された投稿の署名を
//! 同じノードの端末リストで確かめてから数える(偽の反応で数を水増しさせない)。
//! 数えるのは「アカウントごとの最後の操作」(いいね・リポスト)と返信の投稿の数。
//!
//! 索引はメモリ上だけに持ち、起動時に保管中の投稿から作り直す。件数は有界で、
//! 上限に達したら取り込んだ順に古い投稿の分から追い出す(追い出した投稿が期限延長で
//! 再び put されたら、新しい投稿と同じく確かめ直して取り込む)。
//! 数はこのノードが受け取った投稿からのもので、全体の数ではない(目安)。

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use kamelio_core::objects::PublicPost;

/// 索引の上限(反応の件数)。
pub const MAX_ENTRIES: usize = 200_000;
/// 取り込んだ投稿(反応・削除を含むもの)の上限。
pub const MAX_POSTS: usize = 100_000;
/// 1 回の問い合わせで数を返す投稿の数。
pub const MAX_QUERY_KEYS: usize = 64;
/// 1 回の問い合わせで「反応を書いた投稿が今も保管されているか」を確かめる件数の上限
/// (無認証の問い合わせでノードのロックを長く持たせない)。超えた分は確かめずに数える
/// (数は検証できない目安)。
pub const MAX_ALIVE_CHECKS: usize = 4096;
/// 1 件の投稿から読む参照の数。
const MAX_REFS: usize = 16;
/// 旧クエリ互換の写像(保存位置キー → 同一性キー)の上限キー数。
/// 上限に達したら古いキーから追い出す(メモリを有界にする)。
const MAX_LEGACY_TARGETS: usize = 4096;
/// 1 つの旧キーに紐づける同一性キーの数(従来の実装と同じ少数)。
const MAX_LEGACY_IDS_PER_KEY: usize = 4;
/// 数の詰め方(`Keys` の `ver` に いいね << 42 | リポスト << 21 | 返信)。
const COUNT_BITS: u32 = 21;
const COUNT_MAX: u64 = (1 << COUNT_BITS) - 1;

const LIKE: u8 = 0;
const REPOST: u8 = 1;
const REPLY: u8 = 2;

/// (対象の投稿キー, 種類, 反応した側: アカウントか返信の投稿キー)。
type EntryKey = (Vec<u8>, u8, Vec<u8>);
/// 操作の順序(投稿時刻, 端末の連番)。時刻は秒単位なので、同じ秒の操作は連番で決める
/// (アプリの集計と同じ順序)。
type Stamp = (u64, u64);

/// 1 つの操作(いいね・取り消しなど)と、それを書いた投稿。
struct Rec {
    on: bool,
    stamp: Stamp,
    setter: Vec<u8>,
}

/// 覚えておく操作の数(アカウント・対象・種類ごと)。最後の操作の投稿が削除されたら、
/// 削除されていない 1 つ前の操作に戻す(リポスト → 取り消し → 取り消しの投稿を消すと
/// リポストに戻る — アプリの集計と同じ)。
const MAX_RECS: usize = 4;

/// 反応 1 件の状態。操作を時刻の古い順に持ち、最後のものが今の状態。
struct Entry {
    recs: Vec<Rec>,
}

impl Entry {
    /// 操作を時刻の順に入れる。覚えておく数を超えたら最も古いものを捨てる。入れた操作が
    /// 残らなかった(すべてより古かった)ら false。
    fn insert(&mut self, rec: Rec) -> bool {
        if self.recs.iter().any(|r| r.setter == rec.setter && r.stamp == rec.stamp) {
            return false;
        }
        let pos = self.recs.partition_point(|r| r.stamp <= rec.stamp);
        if self.recs.len() >= MAX_RECS && pos == 0 {
            return false;
        }
        self.recs.insert(pos, rec);
        if self.recs.len() > MAX_RECS {
            self.recs.remove(0);
        }
        true
    }

    /// `setter` が書いた操作を外す(著者の削除 — 1 つ前の操作が今の状態になる)。空になったら true。
    fn forget(&mut self, setter: &[u8]) -> bool {
        self.recs.retain(|r| r.setter != setter);
        self.recs.is_empty()
    }

    /// 上限で追い出した投稿 `setter` の操作を外す。それが今の状態(最後の操作)だったら、
    /// それより古い操作も外す(追い出しは取り込んだ順なので、後の取り消しを追い出して前の
    /// いいねを今の状態に戻さない)。空になったら true。
    fn evict(&mut self, setter: &[u8]) -> bool {
        if let Some(i) = self.recs.iter().rposition(|r| r.setter == setter) {
            if i + 1 == self.recs.len() {
                self.recs.clear();
            } else {
                self.recs.retain(|r| r.setter != setter);
            }
        }
        self.recs.is_empty()
    }
}

fn hex_bytes(s: &str, len: usize) -> Option<Vec<u8>> {
    if s.len() != len * 2 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..len)
        .map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect()
}

fn parse_post_ref(s: &str) -> Option<Vec<u8>> {
    let mut it = s.split('.');
    let author = hex_bytes(it.next()?, 32)?;
    let _device = hex_bytes(it.next()?, 16)?;
    let _seq: u64 = it.next()?.parse().ok()?;
    let post_id = hex_bytes(it.next()?, 32)?;
    if it.next().is_some() {
        return None;
    }
    let mut out = Vec::with_capacity(80);
    out.extend_from_slice(&author);
    out.extend_from_slice(&_device);
    out.extend_from_slice(&post_id);
    Some(out)
}

/// 参照の投稿キー(`<著者>.<端末>.<キー連番>.<投稿 ID>`)をノードのキー
/// (著者 32 ‖ 端末 16 ‖ 連番 8)にする。
pub fn node_key(s: &str) -> Option<Vec<u8>> {
    let mut it = s.split('.');
    let author = hex_bytes(it.next()?, 32)?;
    let device = hex_bytes(it.next()?, 16)?;
    let seq: u64 = it.next()?.parse().ok()?;
    hex_bytes(it.next()?, 32)?;
    if it.next().is_some() {
        return None;
    }
    let mut k = author;
    k.extend_from_slice(&device);
    k.extend_from_slice(&seq.to_be_bytes());
    Some(k)
}

/// 投稿の同一性キー(著者 32 ‖ 端末 16 ‖ 投稿 ID 32)。連番(保存位置)は含めない。
pub fn identity_key(s: &str) -> Option<Vec<u8>> {
    let id = parse_post_ref(s)?;
    Some(id.to_vec())
}

fn post_identity(p: &PublicPost) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    out.extend_from_slice(&p.author_id);
    out.extend_from_slice(&p.device_id);
    out.extend_from_slice(&p.post_id);
    out
}

/// 反応・削除の参照を含む投稿か(署名を確かめる前の安価な検査)。
pub fn has_reactions(p: &PublicPost) -> bool {
    p.attachment_refs
        .iter()
        .take(MAX_REFS)
        .any(|r| ["lk:", "ul:", "rp:", "ur:", "re:", "dl:"].iter().any(|pre| r.starts_with(pre)))
}

/// 数を `Keys` の `ver` に詰める。
pub fn pack(likes: u64, reposts: u64, replies: u64) -> u64 {
    (likes.min(COUNT_MAX) << (2 * COUNT_BITS)) | (reposts.min(COUNT_MAX) << COUNT_BITS) | replies.min(COUNT_MAX)
}

/// `pack` の逆(いいね, リポスト, 返信)。
pub fn unpack(v: u64) -> (u64, u64, u64) {
    (
        (v >> (2 * COUNT_BITS)) & COUNT_MAX,
        (v >> COUNT_BITS) & COUNT_MAX,
        v & COUNT_MAX,
    )
}

struct LegacyEntry {
    stamp: u64,
    ids: Vec<Vec<u8>>,
}

/// 旧クエリ互換の写像。1 キーあたり HashSet を確保せず少数の Vec にし、
/// キー数全体も有界にして古いものから追い出す。反応がすべて消えた同一性の
/// 対応は削除・追い出しのときに取り除く。
#[derive(Default)]
struct LegacyTargets {
    map: HashMap<Vec<u8>, LegacyEntry>,
    /// 同一性キー → それを指す旧キー(削除・追い出し時の逆引き)。
    by_identity: HashMap<Vec<u8>, Vec<Vec<u8>>>,
    order: VecDeque<(u64, Vec<u8>)>,
    clock: u64,
}

impl LegacyTargets {
    fn get(&self, key: &[u8]) -> Option<&[Vec<u8>]> {
        self.map.get(key).map(|e| e.ids.as_slice())
    }

    /// 既存キーの操作を新しいものとして更新する(古い順の追い出しから守る)。
    fn touch(&mut self, legacy_key: &[u8]) {
        self.clock = self.clock.wrapping_add(1);
        let stamp = self.clock;
        if let Some(e) = self.map.get_mut(legacy_key) {
            e.stamp = stamp;
        } else {
            return;
        }
        self.order.push_back((stamp, legacy_key.to_vec()));
        if self.order.len() >= MAX_LEGACY_TARGETS * 2 {
            let map = &self.map;
            self.order
                .retain(|(stamp, key)| map.get(key).is_some_and(|e| e.stamp == *stamp));
        }
    }

    fn insert(&mut self, legacy_key: &[u8], identity: &[u8]) {
        if self.map.contains_key(legacy_key) {
            if let Some(e) = self.map.get_mut(legacy_key) {
                if e.ids.len() < MAX_LEGACY_IDS_PER_KEY
                    && !e.ids.iter().any(|id| id.as_slice() == identity)
                {
                    e.ids.push(identity.to_vec());
                    let keys = self.by_identity.entry(identity.to_vec()).or_default();
                    if !keys.iter().any(|k| k.as_slice() == legacy_key) {
                        keys.push(legacy_key.to_vec());
                    }
                }
            }
            self.touch(legacy_key);
            return;
        }
        // 順序キューが古いトークンで肥大しないよう上限の 2 倍で整理する。
        while self.order.len() >= MAX_LEGACY_TARGETS * 2 {
            let Some((stamp, old)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|e| e.stamp == stamp) {
                self.remove_key(&old);
            }
        }
        while self.map.len() >= MAX_LEGACY_TARGETS {
            let Some((stamp, old)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|e| e.stamp == stamp) {
                self.remove_key(&old);
            }
        }
        self.clock = self.clock.wrapping_add(1);
        let stamp = self.clock;
        self.map.insert(
            legacy_key.to_vec(),
            LegacyEntry {
                stamp,
                ids: vec![identity.to_vec()],
            },
        );
        self.order.push_back((stamp, legacy_key.to_vec()));
        let keys = self.by_identity.entry(identity.to_vec()).or_default();
        if !keys.iter().any(|k| k.as_slice() == legacy_key) {
            keys.push(legacy_key.to_vec());
        }
    }

    fn remove_key(&mut self, legacy_key: &[u8]) {
        if let Some(e) = self.map.remove(legacy_key) {
            for id in e.ids {
                if let Some(keys) = self.by_identity.get_mut(&id) {
                    keys.retain(|k| k.as_slice() != legacy_key);
                    if keys.is_empty() {
                        self.by_identity.remove(&id);
                    }
                }
            }
        }
    }

    /// 同一性キーへの対応をすべて外す(その同一性の反応がもう無いとき)。
    fn remove_identity(&mut self, identity: &[u8]) {
        if let Some(keys) = self.by_identity.remove(identity) {
            for key in keys {
                let mut empty = false;
                if let Some(e) = self.map.get_mut(&key) {
                    e.ids.retain(|id| id.as_slice() != identity);
                    empty = e.ids.is_empty();
                }
                if empty {
                    self.map.remove(&key);
                }
            }
        }
    }
}

#[derive(Default)]
pub struct ReactionIndex {
    /// 反応 → 状態。対象ごとに範囲で数えるため BTreeMap。
    map: BTreeMap<EntryKey, Entry>,
    /// 投稿キー(保存位置)→ その投稿が書いた反応(削除・追い出しで取り消すため)。
    by_post: HashMap<Vec<u8>, Vec<EntryKey>>,
    /// 同一性キー→ 反応を書いた投稿の保存位置(ミラーされた投稿の削除に備える)。
    identity_posts: HashMap<Vec<u8>, Vec<Vec<u8>>>,
    /// 保存位置→ 同一性キー(逆引き)。
    post_identity: HashMap<Vec<u8>, Vec<u8>>,
    /// 旧クエリ(保存位置キー)互換用: 保存位置 → 対象の同一性キー(上限つき)。
    legacy_targets: LegacyTargets,
    /// 取り込み済みの投稿キー(期限延長の再 put で検証をやり直さない)。
    seen: HashSet<Vec<u8>>,
    /// 取り込んだ順(追い出しに使う)。
    order: VecDeque<Vec<u8>>,
    /// 著者が削除した投稿の同一性キー(削除が対象より先に届いても、後から届いた対象を数えない)。
    deleted: HashSet<Vec<u8>>,
    /// 旧来の保存位置キー削除集合(保存物がデコードできない場合の版 2 印認可用フォールバック)。
    deleted_legacy: HashSet<Vec<u8>>,
    deleted_order: VecDeque<(Vec<u8>, Vec<u8>)>,
}

impl ReactionIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// 取り込み済みの投稿か。
    pub fn seen(&self, post_key: &[u8]) -> bool {
        self.seen.contains(post_key)
    }

    /// 著者が署名した削除(`dl:`)を確かめた投稿か(旧保存位置キーによる互換判定)。
    pub fn author_deleted(&self, post_key: &[u8]) -> bool {
        self.deleted_legacy.contains(post_key)
    }

    /// 著者が署名した削除(`dl:`)を確かめた投稿か(同一性キー = 著者‖端末‖投稿ID)。
    pub fn author_deleted_identity(&self, identity: &[u8]) -> bool {
        self.deleted.contains(identity)
    }

    fn has_identity_entries(&self, identity: &[u8]) -> bool {
        let start: EntryKey = (identity.to_vec(), 0, Vec::new());
        self.map
            .range(start..)
            .next()
            .is_some_and(|((t, _, _), _)| t.as_slice() == identity)
    }

    /// 反応がすべて消えた対象の旧クエリ互換写像を片付ける。
    fn prune_legacy_for(&mut self, targets: &[Vec<u8>]) {
        for id in targets {
            if !self.has_identity_entries(id) {
                self.legacy_targets.remove_identity(id);
            }
        }
    }

    /// 最も古く取り込んだ投稿の分を追い出す。
    fn evict_oldest(&mut self) -> bool {
        let Some(old) = self.order.pop_front() else {
            return false;
        };
        self.seen.remove(&old);
        if let Some(identity) = self.post_identity.remove(&old) {
            if let Some(list) = self.identity_posts.get_mut(&identity) {
                list.retain(|k| k != &old);
                if list.is_empty() {
                    self.identity_posts.remove(&identity);
                }
            }
        }
        let mut touched: Vec<Vec<u8>> = Vec::new();
        for e in self.by_post.remove(&old).unwrap_or_default() {
            touched.push(e.0.clone());
            // 後の投稿の操作は残す。
            if self.map.get_mut(&e).is_some_and(|v| v.evict(&old)) {
                self.map.remove(&e);
            }
        }
        self.prune_legacy_for(&touched);
        true
    }

    /// 署名を確かめた投稿の反応を取り込む。
    pub fn apply(&mut self, post_key: &[u8], p: &PublicPost) {
        if self.seen.contains(post_key) {
            return;
        }
        // 上限なら古い投稿の分を追い出して場所を空ける(新しい反応を数えなくならないように)。
        while self.seen.len() >= MAX_POSTS || self.map.len() + MAX_REFS > MAX_ENTRIES {
            if !self.evict_oldest() {
                break;
            }
        }
        self.seen.insert(post_key.to_vec());
        self.order.push_back(post_key.to_vec());
        let post_id_key = post_identity(p);
        // 同一性(著者・端末・投稿 ID)または旧保存位置キー(corpus/旧形式の削除参照)で
        // 削除済みの投稿は後から届いても数えない。
        if self.deleted.contains(&post_id_key) || self.deleted_legacy.contains(post_key) {
            return;
        }
        let stamp: Stamp = (p.created_at, p.device_sequence);
        let author = p.author_id.to_vec();
        // 本文・添付のある投稿は引用の可能性がある(rp: を素のリポストとして数えない判定に使う)。
        let contentful = !p.content.trim().is_empty()
            || p.attachment_refs.iter().any(|x| x.starts_with("att:"));
        let mut contributed = false;
        for r in p.attachment_refs.iter().take(MAX_REFS) {
            if let Some(t) = r.strip_prefix("dl:") {
                // 削除は著者自身の投稿にだけ効く。
                let (Some(dk), Some(dk_legacy)) = (identity_key(t), node_key(t)) else {
                    continue;
                };
                if dk[..32] != author[..] {
                    continue;
                }
                if !self.deleted.contains(&dk) {
                    if self.deleted.len() >= MAX_POSTS {
                        if let Some((old_id, old_legacy)) = self.deleted_order.pop_front() {
                            self.deleted.remove(&old_id);
                            self.deleted_legacy.remove(&old_legacy);
                        }
                    }
                    self.deleted.insert(dk.clone());
                    self.deleted_legacy.insert(dk_legacy.clone());
                    self.deleted_order.push_back((dk.clone(), dk_legacy.clone()));
                }
                // 削除した投稿の操作だけを外す(同じアカウントの別の投稿の操作は残し、それが
                // 今の状態になる)。保存位置がミラーされていても同一性で全部外す。同一性が
                // 見つからない旧形式の参照だけ保存位置キーへフォールバックする。
                let mut touched: Vec<Vec<u8>> = Vec::new();
                let mut removed_identity = false;
                if let Some(sources) = self.identity_posts.remove(&dk) {
                    removed_identity = true;
                    for src in sources {
                        self.post_identity.remove(&src);
                        for e in self.by_post.remove(&src).unwrap_or_default() {
                            touched.push(e.0.clone());
                            if self.map.get_mut(&e).is_some_and(|v| v.forget(&src)) {
                                self.map.remove(&e);
                            }
                        }
                    }
                }
                if !removed_identity {
                    if let Some(keys) = self.by_post.remove(&dk_legacy) {
                        for e in keys {
                            touched.push(e.0.clone());
                            if self.map.get_mut(&e).is_some_and(|v| v.forget(&dk_legacy)) {
                                self.map.remove(&e);
                            }
                        }
                    }
                }
                self.prune_legacy_for(&touched);
                continue;
            }
            // 本文・添付のある投稿の rp: は引用リポスト — 素のリポストとしては数えない
            // (引用は独立した投稿で、批判の引用で元の投稿のリポスト数が増えるのは誤り。
            // アプリの集計・通知の区別と同じ判定)。引用の中の ur: も同様に読み飛ばす。
            let (kind, on, target) = if let Some(t) = r.strip_prefix("lk:") {
                (LIKE, true, t)
            } else if let Some(t) = r.strip_prefix("ul:") {
                (LIKE, false, t)
            } else if let Some(t) = r.strip_prefix("rp:") {
                if contentful {
                    continue;
                }
                (REPOST, true, t)
            } else if let Some(t) = r.strip_prefix("ur:") {
                if contentful {
                    continue;
                }
                (REPOST, false, t)
            } else if let Some(t) = r.strip_prefix("re:") {
                (REPLY, true, t)
            } else {
                continue;
            };
            let (Some(tk_id), Some(tk_legacy)) = (identity_key(target), node_key(target)) else {
                continue;
            };
            let id = if kind == REPLY {
                post_id_key.clone()
            } else {
                author.clone()
            };
            let key: EntryKey = (tk_id.clone(), kind, id);
            let rec = Rec {
                on,
                stamp,
                setter: post_key.to_vec(),
            };
            // 後から届いた古い操作は時刻の順に入る(今の状態は最も新しい操作)。
            let full = self.map.len() >= MAX_ENTRIES;
            let accepted = self.map.contains_key(&key) || !full;
            if !accepted {
                continue;
            }
            match self.map.get_mut(&key) {
                Some(v) => {
                    if !v.insert(rec) {
                        continue;
                    }
                }
                None => {
                    self.map.insert(key.clone(), Entry { recs: vec![rec] });
                }
            }
            // 旧クエリ互換の写像は新しい操作を実際に取り込めたものだけに限り、
            // 1 つの旧キーが大量の投稿 ID を無制限に溜めないよう少数で打ち切る。
            // キー数全体も有界(古いものから追い出す)。
            self.legacy_targets.insert(&tk_legacy, &tk_id);
            contributed = true;
            let list = self.by_post.entry(post_key.to_vec()).or_default();
            if list.len() < MAX_REFS && !list.contains(&key) {
                list.push(key);
            }
        }
        if contributed {
            let list = self.identity_posts.entry(post_id_key.clone()).or_default();
            if !list.iter().any(|k| k == post_key) {
                list.push(post_key.to_vec());
            }
            self.post_identity.insert(post_key.to_vec(), post_id_key);
        }
    }

    fn counts_for_identity(
        &self,
        target: &[u8],
        alive: &mut impl FnMut(&[u8]) -> bool,
        budget: &mut usize,
    ) -> (u64, u64, u64) {
        let mut c = [0u64; 3];
        let start: EntryKey = (target.to_vec(), 0, Vec::new());
        for ((t, kind, _), e) in self.map.range(start..) {
            if t[..] != target[..] {
                break;
            }
            let Some(last) = e.recs.last().filter(|r| r.on) else {
                continue;
            };
            let ok = if *budget > 0 {
                *budget -= 1;
                alive(&last.setter)
            } else {
                true
            };
            if ok {
                if let Some(x) = c.get_mut(*kind as usize) {
                    *x += 1;
                }
            }
        }
        (c[0], c[1], c[2])
    }

    /// 投稿への反応の数(いいね, リポスト, 返信)。`alive` はその反応を書いた投稿が今も
    /// 保管されているか(期限切れ・配信拒否・削除の印への置き換えで消えた投稿の反応は数えない)。
    pub fn counts(&self, target: &[u8], alive: impl Fn(&[u8]) -> bool) -> (u64, u64, u64) {
        let mut unlimited = usize::MAX;
        self.counts_budgeted(target, alive, &mut unlimited)
    }

    /// `counts` と同じだが、`alive` を呼ぶ回数を `budget` までにする(呼ぶたびに減らす)。
    /// 使い切った後の反応は確かめずに数える。範囲の走査は対象ごとの件数(全体で
    /// `MAX_ENTRIES` まで)だけで、確かめる重い処理は問い合わせ全体で有界になる。
    pub fn counts_budgeted(
        &self,
        target: &[u8],
        mut alive: impl FnMut(&[u8]) -> bool,
        budget: &mut usize,
    ) -> (u64, u64, u64) {
        if target.len() == 80 {
            return self.counts_for_identity(target, &mut alive, budget);
        }
        let mut c = [0u64; 3];
        if let Some(ids) = self.legacy_targets.get(target) {
            for id in ids {
                let (l, r, p) = self.counts_for_identity(id, &mut alive, budget);
                c[0] += l;
                c[1] += r;
                c[2] += p;
            }
        }
        (c[0], c[1], c[2])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn key_str(author: u8, seq: u64) -> String {
        format!("{}.{}.{seq}.{}", hex(&[author; 32]), hex(&[author; 16]), hex(&[9; 32]))
    }

    fn post(author: u8, at: u64, refs: Vec<String>) -> PublicPost {
        PublicPost {
            post_id: [at as u8; 32],
            author_id: [author; 32],
            device_id: [author; 16],
            device_sequence: at,
            previous_hash: [0; 32],
            created_at: at,
            visibility: "public".into(),
            content: String::new(),
            attachment_refs: refs,
            revision: 0,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        }
    }

    fn pk(author: u8, seq: u64) -> Vec<u8> {
        node_key(&key_str(author, seq)).unwrap()
    }

    #[test]
    fn counts_last_action_per_account_and_deletions() {
        let mut idx = ReactionIndex::new();
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        idx.apply(&pk(2, 1), &post(2, 10, vec![format!("lk:{target}")]));
        idx.apply(&pk(3, 1), &post(3, 11, vec![format!("lk:{target}")]));
        // 同じアカウントのいいねは 1 回だけ数える。
        idx.apply(&pk(3, 2), &post(3, 12, vec![format!("lk:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (2, 0, 0));
        // 取り消し。後から届いた古いいいねでは戻らない。
        idx.apply(&pk(2, 3), &post(2, 20, vec![format!("ul:{target}")]));
        idx.apply(&pk(2, 2), &post(2, 15, vec![format!("lk:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (1, 0, 0));
        // 返信は投稿ごと。削除で減る(他人の削除は効かない)。
        idx.apply(&pk(4, 1), &post(4, 30, vec![format!("re:{target}")]));
        idx.apply(&pk(4, 2), &post(4, 31, vec![format!("re:{target}")]));
        idx.apply(&pk(5, 1), &post(5, 32, vec![format!("rp:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (1, 1, 2));
        idx.apply(&pk(6, 1), &post(6, 40, vec![format!("dl:{}", key_str(4, 1))]));
        assert_eq!(idx.counts(&tk, |_| true), (1, 1, 2));
        idx.apply(&pk(4, 3), &post(4, 41, vec![format!("dl:{}", key_str(4, 1))]));
        assert_eq!(idx.counts(&tk, |_| true), (1, 1, 1));
        // 削除が対象より先に届いても、後から届いた対象は数えない。
        idx.apply(&pk(7, 2), &post(7, 51, vec![format!("dl:{}", key_str(7, 1))]));
        idx.apply(&pk(7, 1), &post(7, 50, vec![format!("re:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (1, 1, 1));
        // 別の投稿の数は混ざらない。
        assert_eq!(idx.counts(&pk(1, 6), |_| true), (0, 0, 0));
        assert_eq!(unpack(pack(3, 2, 1)), (3, 2, 1));
        assert_eq!(unpack(pack(u64::MAX, 0, 0)).0, COUNT_MAX);
    }

    fn quote_post(author: u8, at: u64, seq: u64, refs: Vec<String>) -> PublicPost {
        PublicPost {
            content: "これは酷い".into(),
            device_sequence: seq,
            ..post(author, at, refs)
        }
    }

    #[test]
    fn quotes_do_not_count_as_reposts() {
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        let mut idx = ReactionIndex::new();
        // 本文つきの rp:(引用)はリポスト数に入らない — 批判の引用で数が増えるのは誤り。
        idx.apply(&pk(2, 1), &quote_post(2, 10, 1, vec![format!("rp:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (0, 0, 0));
        // 添付だけの rp: も引用(本文は無くても内容を持つ投稿)。
        let mut with_att = post(3, 11, vec!["att:abc".into(), format!("rp:{target}")]);
        with_att.device_sequence = 2;
        idx.apply(&pk(3, 1), &with_att);
        assert_eq!(idx.counts(&tk, |_| true), (0, 0, 0));
        // 本文の無い素のリポストは数える。
        idx.apply(&pk(4, 1), &post_seq(4, 12, 1, vec![format!("rp:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (0, 1, 0));
        // 引用と素のリポストの併存 — 引用側を消しても数は変わらない(引用は最初から無関係)。
        idx.apply(&pk(2, 2), &post_seq(2, 13, 2, vec![format!("dl:{}", key_str(2, 1))]));
        assert_eq!(idx.counts(&tk, |_| true), (0, 1, 0));
    }

    fn post_seq(author: u8, at: u64, seq: u64, refs: Vec<String>) -> PublicPost {
        PublicPost {
            device_sequence: seq,
            ..post(author, at, refs)
        }
    }

    #[test]
    fn same_second_actions_follow_sequence_order() {
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        // いいね(連番 1)→ 取り消し(連番 2)が同じ秒。届く順が逆でも取り消しが勝つ。
        let mut idx = ReactionIndex::new();
        idx.apply(&pk(2, 2), &post_seq(2, 10, 2, vec![format!("ul:{target}")]));
        idx.apply(&pk(2, 1), &post_seq(2, 10, 1, vec![format!("lk:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (0, 0, 0));
    }

    #[test]
    fn deleting_an_older_repost_keeps_the_newer_one() {
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        let mut idx = ReactionIndex::new();
        // リポスト(連番 1)の後にリポストの付け直し(連番 2)。前のを消しても後のは残る。
        idx.apply(&pk(2, 1), &post_seq(2, 10, 1, vec![format!("rp:{target}")]));
        idx.apply(&pk(2, 2), &post_seq(2, 11, 2, vec![format!("rp:{target}")]));
        idx.apply(&pk(2, 3), &post_seq(2, 12, 3, vec![format!("dl:{}", key_str(2, 1))]));
        assert_eq!(idx.counts(&tk, |_| true), (0, 1, 0));
        // 後のを消せば 0(前のは削除済みで戻らない)。
        idx.apply(&pk(2, 4), &post_seq(2, 13, 4, vec![format!("dl:{}", key_str(2, 2))]));
        assert_eq!(idx.counts(&tk, |_| true), (0, 0, 0));
    }

    #[test]
    fn deleting_the_latest_reaction_falls_back_to_the_previous_one() {
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        let mut idx = ReactionIndex::new();
        // リポスト(連番 1)の後に付け直し(連番 2)。後のを消しても前のリポストに戻る。
        idx.apply(&pk(2, 1), &post_seq(2, 10, 1, vec![format!("rp:{target}")]));
        idx.apply(&pk(2, 2), &post_seq(2, 11, 2, vec![format!("rp:{target}")]));
        idx.apply(&pk(2, 3), &post_seq(2, 12, 3, vec![format!("dl:{}", key_str(2, 2))]));
        assert_eq!(idx.counts(&tk, |_| true), (0, 1, 0));
        // いいね → 取り消しの取り消し投稿を消すと、いいねに戻る(届く順が逆でも)。
        idx.apply(&pk(3, 2), &post_seq(3, 21, 2, vec![format!("ul:{target}")]));
        idx.apply(&pk(3, 1), &post_seq(3, 20, 1, vec![format!("lk:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (0, 1, 0));
        idx.apply(&pk(3, 3), &post_seq(3, 22, 3, vec![format!("dl:{}", key_str(3, 2))]));
        assert_eq!(idx.counts(&tk, |_| true), (1, 1, 0));
    }

    #[test]
    fn evicting_the_latest_action_does_not_revive_an_older_one() {
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        let mut idx = ReactionIndex::new();
        // 取り消し(時刻は後)が先に届き、いいね(時刻は前)が後から届いた。
        idx.apply(&pk(3, 2), &post_seq(3, 21, 2, vec![format!("ul:{target}")]));
        idx.apply(&pk(3, 1), &post_seq(3, 20, 1, vec![format!("lk:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (0, 0, 0));
        // 取り込んだ順に追い出すと取り消しが先に消える。前のいいねを今の状態に戻さない。
        assert!(idx.evict_oldest());
        assert_eq!(idx.counts(&tk, |_| true), (0, 0, 0));
        // 最後の操作でないものを追い出しても、今の状態は変わらない。
        idx.apply(&pk(4, 1), &post_seq(4, 30, 1, vec![format!("lk:{target}")]));
        idx.apply(&pk(4, 2), &post_seq(4, 31, 2, vec![format!("rp:{target}")]));
        idx.apply(&pk(4, 3), &post_seq(4, 32, 3, vec![format!("ul:{target}")]));
        idx.apply(&pk(4, 4), &post_seq(4, 33, 4, vec![format!("lk:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (1, 1, 0));
        assert!(idx.evict_oldest()); // (3, 1) のいいね(既に外れている)
        assert!(idx.evict_oldest()); // (4, 1) のいいね(最後の操作ではない)
        assert_eq!(idx.counts(&tk, |_| true), (1, 1, 0));
    }

    #[test]
    fn evicts_oldest_posts_instead_of_saturating() {
        let mut idx = ReactionIndex::new();
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        let author = |i: usize| -> PublicPost {
            let mut p = post_seq(2, 10 + i as u64, i as u64, vec![format!("lk:{target}")]);
            p.author_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            p
        };
        let key = |i: usize| -> Vec<u8> {
            let mut k = pk(2, i as u64);
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            k
        };
        for i in 0..MAX_POSTS + 10 {
            idx.apply(&key(i), &author(i));
        }
        // 上限を超えても新しい反応は数え、古いものから追い出す。
        assert_eq!(idx.counts(&tk, |_| true).0, MAX_POSTS as u64);
        assert!(idx.seen(&key(MAX_POSTS + 9)));
        assert!(!idx.seen(&key(0)));
        assert!(idx.seen.len() <= MAX_POSTS && idx.order.len() == idx.seen.len());
    }

    #[test]
    fn reactions_of_vanished_posts_are_not_counted() {
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        let mut idx = ReactionIndex::new();
        idx.apply(&pk(2, 1), &post(2, 10, vec![format!("lk:{target}")]));
        idx.apply(&pk(3, 1), &post(3, 11, vec![format!("re:{target}")]));
        assert_eq!(idx.counts(&tk, |_| true), (1, 0, 1));
        // いいねを書いた投稿が消えた(期限切れ・配信拒否)。
        let gone = pk(2, 1);
        assert_eq!(idx.counts(&tk, |k| k != gone.as_slice()), (0, 0, 1));
    }

    #[test]
    fn alive_checks_are_bounded_per_query() {
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        let mut idx = ReactionIndex::new();
        for a in 2..12u8 {
            idx.apply(&pk(a, 1), &post(a, 10, vec![format!("lk:{target}")]));
        }
        let calls = std::cell::Cell::new(0usize);
        let mut budget = 3;
        // 確かめるのは 3 件まで(すべて消えた扱い)。残りの 7 件は確かめずに数える。
        let c = idx.counts_budgeted(
            &tk,
            |_| {
                calls.set(calls.get() + 1);
                false
            },
            &mut budget,
        );
        assert_eq!(c, (7, 0, 0));
        assert_eq!(calls.get(), 3);
        assert_eq!(budget, 0);
    }

    #[test]
    fn rejects_malformed_keys() {
        assert!(node_key("zz").is_none());
        assert!(node_key(&format!("{}.x", key_str(1, 1))).is_none());
        assert!(node_key(&key_str(1, 1)).is_some_and(|k| k.len() == 56));
    }

    fn post_same_identity(author: u8, seq: u64, at: u64, refs: Vec<String>) -> PublicPost {
        let mut p = post_seq(author, at, seq, refs);
        p.post_id = [9u8; 32];
        p
    }

    #[test]
    fn legacy_targets_are_bounded_and_oldest_evicted() {
        let mut idx = ReactionIndex::new();
        let total = MAX_LEGACY_TARGETS + 50;
        for i in 0..total as u64 {
            let target = format!(
                "{}.{}.{}.{}",
                hex(&[1u8; 32]),
                hex(&[1u8; 16]),
                i,
                hex(&[2u8; 32])
            );
            let mut p = post_seq(2, 10 + i, i, vec![format!("lk:{target}")]);
            p.post_id[..8].copy_from_slice(&i.to_be_bytes());
            idx.apply(&pk(3, i), &p);
        }
        assert!(idx.legacy_targets.map.len() <= MAX_LEGACY_TARGETS);
        assert!(idx.legacy_targets.by_identity.len() <= MAX_LEGACY_TARGETS * MAX_LEGACY_IDS_PER_KEY);
        let oldest = format!(
            "{}.{}.{}.{}",
            hex(&[1u8; 32]),
            hex(&[1u8; 16]),
            0,
            hex(&[2u8; 32])
        );
        assert!(!idx.legacy_targets.map.contains_key(&node_key(&oldest).unwrap()));
        let newest_seq = (total - 1) as u64;
        let newest = format!(
            "{}.{}.{}.{}",
            hex(&[1u8; 32]),
            hex(&[1u8; 16]),
            newest_seq,
            hex(&[2u8; 32])
        );
        assert_eq!(
            idx.counts(&node_key(&newest).unwrap(), |_| true).0,
            1
        );
    }

    #[test]
    fn legacy_target_reuse_refreshes_order_and_survives_eviction() {
        let mut idx = ReactionIndex::new();
        let target_for = |i: u64| {
            let mut pid = [0u8; 32];
            pid[24..].copy_from_slice(&i.to_be_bytes());
            format!(
                "{}.{}.{}.{}",
                hex(&[1u8; 32]),
                hex(&[1u8; 16]),
                i,
                hex(&pid)
            )
        };
        let hot = target_for(0);
        let hot_key = node_key(&hot).unwrap();
        idx.apply(&pk(2, 1), &post(2, 10, vec![format!("lk:{hot}")]));
        let total = (MAX_LEGACY_TARGETS + 100) as u64;
        for i in 1..total {
            let target = target_for(i);
            let mut p = post_seq(2, 1_000 + i, 1_000 + i, vec![format!("lk:{target}")]);
            p.post_id[..8].copy_from_slice(&i.to_be_bytes());
            idx.apply(&pk(3, i), &p);
            // 定期的に対象を再利用する(古い実装は順序を更新しないので追い出される)。
            if i % 512 == 0 {
                let p = post_seq(2, 100_000 + i, 100_000 + i, vec![format!("lk:{hot}")]);
                idx.apply(&pk(4, i), &p);
            }
        }
        assert!(idx.legacy_targets.map.len() <= MAX_LEGACY_TARGETS);
        assert!(
            idx.legacy_targets.map.contains_key(&hot_key),
            "reused legacy target must survive eviction"
        );
        let identity = identity_key(&hot).unwrap();
        assert!(
            idx.legacy_targets
                .by_identity
                .get(&identity)
                .is_some_and(|keys| keys.iter().any(|k| k == &hot_key)),
            "identity reverse mapping must stay in sync"
        );
        assert!(idx.counts(&hot_key, |_| true).0 >= 1);
    }

    #[test]
    fn legacy_target_mapping_pruned_when_reaction_source_deleted() {
        let mut idx = ReactionIndex::new();
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        idx.apply(
            &pk(2, 1),
            &post_same_identity(2, 1, 10, vec![format!("lk:{target}")]),
        );
        assert_eq!(idx.counts(&tk, |_| true).0, 1);
        assert_eq!(idx.legacy_targets.map.len(), 1);
        // 反応を書いた投稿を著者が削除すると、反応が消えて旧写像も片付く。
        idx.apply(
            &pk(2, 2),
            &post_same_identity(2, 2, 11, vec![format!("dl:{}", key_str(2, 1))]),
        );
        assert_eq!(idx.counts(&tk, |_| true).0, 0);
        assert!(idx.legacy_targets.map.is_empty());
        assert!(idx.legacy_targets.by_identity.is_empty());
    }

    #[test]
    fn mirrored_reaction_identity_deletion_removes_all_aliases() {
        let mut idx = ReactionIndex::new();
        let target = key_str(1, 5);
        let tk = node_key(&target).unwrap();
        // 同じ投稿(同一性は同じ)が 2 つの保存位置にミラーされている。
        let p = post_same_identity(2, 1, 10, vec![format!("lk:{target}")]);
        idx.apply(&pk(2, 1), &p);
        let mut mirrored = p.clone();
        mirrored.device_sequence = 99;
        idx.apply(&pk(2, 99), &mirrored);
        assert_eq!(idx.counts(&tk, |_| true).0, 1);
        // 削除の参照が一方の保存位置を指しても、同一性で両方の反応が外れる。
        idx.apply(
            &pk(2, 2),
            &post_same_identity(2, 2, 11, vec![format!("dl:{}", key_str(2, 1))]),
        );
        assert_eq!(idx.counts(&tk, |_| true).0, 0);
        assert!(idx.legacy_targets.map.is_empty());
    }
}
