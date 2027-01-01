//! 公開オブジェクトストア(§7.2 / §19.1 の配布基盤)。
//!
//! 署名済み公開オブジェクト(プロフィール・端末リスト・バンドル・
//! 公開投稿)を保管する。オブジェクトは自己検証可能なので、ノードは
//! 内容を信用しない。ノードが強制するのは:
//!
//! - 版の単調増加(巻き戻し差し替えを配布層でも防ぐ)
//! - サイズ・個数の上限(スパム抑止)
//! - 期限切れの除去

use crate::node::DeliveryError;
use std::collections::BTreeMap;

/// オブジェクトの最大サイズ(256 KiB)。
///
/// プロフィール・バンドルは小さいが、バンドルは PQ 鍵を含み
/// 数十 KiB になりうる。投稿は本文を小さく保つ前提。
pub const MAX_OBJECT_LEN: usize = 256 * 1024;
/// ストア全体のオブジェクト数上限。
pub const MAX_OBJECTS: usize = 65536;
/// ストア全体の保管バイト上限(オブジェクト本体 + キー)。
/// 個数上限だけでは 65536 × 256 KiB = 16 GiB まで積めてしまうため、
/// 無認証 put によるメモリ枯渇を防ぐ全体上限を設ける。
pub const MAX_TOTAL_OBJECT_BYTES: usize = 256 * 1024 * 1024;
/// オブジェクトキーの最大長。正規のキーは最長 56 バイト(投稿キー)。
/// キーは本体上限の対象外なので、別途制限しないと巨大キーで枯渇させられる。
pub const MAX_OBJECT_KEY_LEN: usize = 128;
/// 列挙の最大返却数。
pub const MAX_LIST_RESULTS: usize = 512;

/// 保管期限の最大 TTL(秒)。90 日。
///
/// ノードローカルのポリシー上限(ワイヤプロトコルの変更ではない)。
/// put は無認証なので、攻撃者は他人のキーに巨大な版番号のゴミを
/// 保管できてしまう(version-floor DoS)。ただしノードは期限切れと
/// ともに版の床を忘れるため、TTL を有限に制限すれば攻撃の持続時間も
/// 同じ期間に限定される。上限がなければ攻撃者は遠未来の期限で
/// ほぼ永続的に締め出せた。
pub const MAX_OBJECT_TTL_SECS: u64 = 90 * 24 * 3600;

/// 保管されたオブジェクト。
#[derive(Clone, Debug)]
pub struct StoredObject {
    pub version: u64,
    pub object: Vec<u8>,
    pub expires_at: u64,
    /// 運用者の配信拒否に一致するため配信を止めている。TTL までは保管したままにし、
    /// 拒否が解除されれば配信へ戻す。期限切れは通常どおり落ちる。
    pub quarantined: bool,
}

/// 版管理つき公開オブジェクトストア。
pub struct ObjectStore {
    /// (kind, key) → オブジェクト(プレフィックス列挙を O(log N + K) で行うため BTreeMap)。
    objects: BTreeMap<(u64, Vec<u8>), StoredObject>,
    /// 保管中のオブジェクト本体 + キーの合計バイト。
    total_bytes: usize,
    /// 直近の期限切れ一括掃除の時刻(満杯時の連打による全走査 DoS を防ぐため 1 秒に 1 回)。
    last_sweep: Option<u64>,
}

fn entry_cost(key: &[u8], object: &[u8]) -> usize {
    key.len() + object.len()
}

impl Default for ObjectStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ObjectStore {
    pub fn new() -> Self {
        ObjectStore {
            objects: BTreeMap::new(),
            total_bytes: 0,
            last_sweep: None,
        }
    }

    /// 期限切れを掃除し、全体バイト数を更新する(1 秒に 1 回に制限)。
    fn sweep_expired(&mut self, now: u64) {
        if self.last_sweep == Some(now) {
            return;
        }
        self.last_sweep = Some(now);
        let mut freed = 0usize;
        self.objects.retain(|(_, key), o| {
            if o.expires_at > now {
                true
            } else {
                freed += entry_cost(key, &o.object);
                false
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(freed);
    }

    /// 1 件を除去し、全体バイト数を更新する。
    fn remove_entry(&mut self, k: &(u64, Vec<u8>)) {
        if let Some(o) = self.objects.remove(k) {
            self.total_bytes = self
                .total_bytes
                .saturating_sub(entry_cost(&k.1, &o.object));
        }
    }

    /// 保管中の合計バイト(診断・テスト用)。
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// 条件に合うキーのオブジェクトを隔離状態にする/配信へ戻す(運用者の配信拒否用)。
    /// 戻り値は状態が変わったもの(種別, キー, 版, 新しい隔離状態)。
    pub(crate) fn set_quarantined_matching(
        &mut self,
        mut f: impl FnMut(u64, &[u8], &[u8]) -> bool,
    ) -> Vec<(u64, Vec<u8>, u64, bool)> {
        let mut changed = Vec::new();
        for ((kind, key), o) in self.objects.iter_mut() {
            let quarantined = f(*kind, key, &o.object);
            if o.quarantined != quarantined {
                o.quarantined = quarantined;
                changed.push((*kind, key.clone(), o.version, quarantined));
            }
        }
        changed
    }

    /// 配信に出せる保管中の 1 件(期限は見ない。隔離中は None。ジャーナル記録用)。
    pub(crate) fn stored(&self, kind: u64, key: &[u8]) -> Option<&StoredObject> {
        self.objects
            .get(&(kind, key.to_vec()))
            .filter(|o| !o.quarantined)
    }

    /// 接頭辞に一致する期限内の 1 件ずつを、キーの大きい順に最大 `limit` 件(キー, 中身)。
    /// フィルタを `take(limit)` より前に適用するため、
    /// 偽装オブジェクトが上位キーを埋めても正当なオブジェクトが走査から漏れない。
    pub(crate) fn last_with_prefix_where(
        &self,
        kind: u64,
        prefix: &[u8],
        limit: usize,
        now: u64,
        mut keep: impl FnMut(&[u8], &StoredObject) -> bool,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut upper = prefix.to_vec();
        upper.extend_from_slice(&[0xFF; 64]);
        self.objects
            .range((kind, prefix.to_vec())..=(kind, upper))
            .rev()
            .filter(|((_, k), o)| {
                k.starts_with(prefix)
                    && o.expires_at > now
                    && !o.quarantined
                    && keep(k, o)
            })
            .take(limit)
            .map(|((_, k), o)| (k.clone(), o.object.clone()))
            .collect()
    }

    /// 全件の走査(ジャーナル圧縮用)。
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&(u64, Vec<u8>), &StoredObject)> {
        self.objects.iter()
    }

    /// ジャーナルの再生で 1 件を置く(版の規則は適用しない — 記録は保管後の状態)。
    /// 形式・容量の上限と期限は検査する。
    /// `at` はこのレコードが書かれた時刻(実行時の put の時刻)。上限に当たったら、
    /// その時点で期限切れだったものを捨てて再判定する(実行時の受け入れの再現。
    /// node の `restore_envelope` と同じ方針)。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn restore(
        &mut self,
        kind: u64,
        key: &[u8],
        version: u64,
        object: Vec<u8>,
        expires_at: u64,
        at: u64,
        now: u64,
    ) {
        if object.len() > MAX_OBJECT_LEN || key.len() > MAX_OBJECT_KEY_LEN {
            return;
        }
        // 通常レコード(at>0)は実行時の TTL 上限を、圧縮書き出し(at=0)は再生時刻の
        // 上限を検査する。壊れた・改ざんしたジャーナルの期限を無期限にしない。
        let base = if at == 0 { now } else { at };
        if at > now
            || expires_at <= base
            || expires_at - base > MAX_OBJECT_TTL_SECS
            || expires_at > now.saturating_add(MAX_OBJECT_TTL_SECS)
        {
            return;
        }
        let k = (kind, key.to_vec());
        let new_cost = entry_cost(key, &object);
        let over = |s: &Self| {
            let old = s.objects.get(&k).map(|o| entry_cost(key, &o.object)).unwrap_or(0);
            (!s.objects.contains_key(&k) && s.objects.len() >= MAX_OBJECTS)
                || s.total_bytes.saturating_sub(old).saturating_add(new_cost) > MAX_TOTAL_OBJECT_BYTES
        };
        if over(self) {
            self.purge_expired_now(at);
            if over(self) {
                return;
            }
        }
        let old_cost = self.objects.get(&k).map(|o| entry_cost(key, &o.object)).unwrap_or(0);
        self.objects.insert(
            k,
            StoredObject {
                version,
                object,
                expires_at,
                quarantined: false,
            },
        );
        self.total_bytes = self.total_bytes.saturating_sub(old_cost).saturating_add(new_cost);
    }

    /// ジャーナルの再生で既存の 1 件の版・期限だけを更新する。
    pub(crate) fn restore_meta(&mut self, kind: u64, key: &[u8], version: u64, expires_at: u64) {
        if let Some(o) = self.objects.get_mut(&(kind, key.to_vec())) {
            o.version = version;
            o.expires_at = expires_at;
        }
    }

    /// ジャーナルの再生で隔離状態だけを戻す(対象が無ければ捨てる)。
    pub(crate) fn restore_quarantine(&mut self, kind: u64, key: &[u8], quarantined: bool) {
        if let Some(o) = self.objects.get_mut(&(kind, key.to_vec())) {
            o.quarantined = quarantined;
        }
    }

    /// 期限切れを即座に掃除する(起動時の再生後に使う)。
    pub(crate) fn purge_expired_now(&mut self, now: u64) {
        self.last_sweep = None;
        self.sweep_expired(now);
    }

    /// 内容がキーから一意に決まる(自己証明の)オブジェクトを保管する。
    ///
    /// 既に同じ内容が保管されていれば、版に関係なく期限だけを延ばす
    /// (`max(既存, 新)`)。内容が変わり得ないので版の単調性は意味を持たず、
    /// 第三者が最大の版・短い期限で置き直しても、正当な所有者の延長を
    /// 締め出せないようにする。**版は上げない**(無認証の再 put で版を上げられると、
    /// 投稿を版 1 として扱う索引から外され、著者の削除の印(版 2)も拒否される)。
    /// 内容が異なる・未保管なら通常の [`Self::put`] と同じ。
    /// 内容とキーの対応の検査は呼び出し側の責任。
    pub fn put_immutable(
        &mut self,
        kind: u64,
        key: &[u8],
        version: u64,
        object: Vec<u8>,
        expires_at: u64,
        now: u64,
    ) -> Result<(), DeliveryError> {
        if expires_at <= now || expires_at - now > MAX_OBJECT_TTL_SECS {
            return Err(DeliveryError::ObjectExpired);
        }
        let k = (kind, key.to_vec());
        if let Some(existing) = self.objects.get_mut(&k) {
            if existing.expires_at > now && existing.object == object {
                existing.expires_at = existing.expires_at.max(expires_at);
                return Ok(());
            }
        }
        self.put(kind, key, version, object, expires_at, now)
    }

    /// オブジェクトを保管する。
    ///
    /// 既存オブジェクトの version 以上の version は拒否する
    /// (巻き戻し・リプレイによる差し替え防止)。
    pub fn put(
        &mut self,
        kind: u64,
        key: &[u8],
        version: u64,
        object: Vec<u8>,
        expires_at: u64,
        now: u64,
    ) -> Result<(), DeliveryError> {
        if object.len() > MAX_OBJECT_LEN || key.len() > MAX_OBJECT_KEY_LEN {
            return Err(DeliveryError::CapacityExceeded);
        }
        if expires_at <= now {
            // 既に期限切れのものは保管しない。
            return Err(DeliveryError::ObjectExpired);
        }
        if expires_at - now > MAX_OBJECT_TTL_SECS {
            // 過大な期限は version-floor DoS の持続時間を伸ばすだけなので拒否。
            return Err(DeliveryError::ObjectExpired);
        }
        let k = (kind, key.to_vec());
        // 期限切れの既存エントリは版の床として扱わない(先に除去する)。
        // 除去しないと、get/list/容量掃除がそのキーに触れるまで、
        // 期限切れの巨大版番号が正当な更新を締め出し続ける(TTL 緩和の無効化)。
        if matches!(self.objects.get(&k), Some(o) if o.expires_at <= now) {
            self.remove_entry(&k);
        }
        if let Some(existing) = self.objects.get(&k) {
            if version <= existing.version {
                // 巻き戻し・同版の差し替えは拒否。
                return Err(DeliveryError::VersionRollback);
            }
        }
        let new_cost = entry_cost(key, &object);
        let old_cost = self
            .objects
            .get(&k)
            .map(|o| entry_cost(key, &o.object))
            .unwrap_or(0);
        let over_count = !self.objects.contains_key(&k) && self.objects.len() >= MAX_OBJECTS;
        let over_bytes =
            self.total_bytes.saturating_sub(old_cost).saturating_add(new_cost) > MAX_TOTAL_OBJECT_BYTES;
        if over_count || over_bytes {
            // 容量いっぱいのときは期限切れを掃除してから再判定する。
            // 掃除しないと、期限切れの残骸が新規保管を締め出す。
            self.sweep_expired(now);
            let old_cost = self
                .objects
                .get(&k)
                .map(|o| entry_cost(key, &o.object))
                .unwrap_or(0);
            if (!self.objects.contains_key(&k) && self.objects.len() >= MAX_OBJECTS)
                || self.total_bytes.saturating_sub(old_cost).saturating_add(new_cost) > MAX_TOTAL_OBJECT_BYTES
            {
                return Err(DeliveryError::CapacityExceeded);
            }
        }
        if let Some(old) = self.objects.insert(
            k,
            StoredObject {
                version,
                object,
                expires_at,
                quarantined: false,
            },
        ) {
            self.total_bytes = self
                .total_bytes
                .saturating_sub(entry_cost(key, &old.object));
        }
        self.total_bytes += new_cost;
        Ok(())
    }

    /// オブジェクトを取得する。期限切れは除去して NotFound 相当。
    pub fn get(&mut self, kind: u64, key: &[u8], now: u64) -> Option<(u64, Vec<u8>)> {
        let k = (kind, key.to_vec());
        let expired = matches!(self.objects.get(&k), Some(o) if o.expires_at <= now);
        if expired {
            self.remove_entry(&k);
            return None;
        }
        self.objects
            .get(&k)
            .filter(|o| !o.quarantined)
            .map(|o| (o.version, o.object.clone()))
    }

    /// 管理 GUI 用: 隔離中(配信拒否)でも期限内のオブジェクトを返す。
    /// 通常の `get` は隔離中を配信しないため None になるが、管理画面では拒否済みの
    /// 投稿・アカウントの検証と拒否解除の判断に必要になる。
    pub fn get_including_quarantined(
        &mut self,
        kind: u64,
        key: &[u8],
        now: u64,
    ) -> Option<(u64, Vec<u8>)> {
        let k = (kind, key.to_vec());
        let expired = matches!(self.objects.get(&k), Some(o) if o.expires_at <= now);
        if expired {
            self.remove_entry(&k);
            return None;
        }
        self.objects
            .get(&k)
            .map(|o| (o.version, o.object.clone()))
    }

    /// プレフィックスでキーを列挙する。(key, version) を昇順で返す。
    /// BTreeMap の範囲走査により O(log N + MAX_LIST_RESULTS) で動作し、
    /// グローバルロック下での全走査・全件ソートを避ける。
    /// 走査中に期限切れ残骸をスキップした場合は 1 秒スロットル付き掃除を起動し、
    /// 期限切れの蓄積で次回以降が O(N) 劣化するのを防ぐ。
    pub fn list(&mut self, kind: u64, prefix: &[u8], now: u64) -> Vec<(Vec<u8>, u64)> {
        self.list_from(kind, prefix, None, now)
    }

    /// `from` 以上のキーから列挙する(`from` が接頭辞より前なら接頭辞の先頭から)。
    pub fn list_from(
        &mut self,
        kind: u64,
        prefix: &[u8],
        from: Option<&[u8]>,
        now: u64,
    ) -> Vec<(Vec<u8>, u64)> {
        self.list_from_filtered(kind, prefix, from, now, |_| true)
    }

    /// `list_from` と同じだが、`keep` に通るキーだけを数える(件数の上限は通ったものに適用)。
    pub fn list_from_filtered(
        &mut self,
        kind: u64,
        prefix: &[u8],
        from: Option<&[u8]>,
        now: u64,
        keep: impl Fn(&[u8]) -> bool,
    ) -> Vec<(Vec<u8>, u64)> {
        let first = match from {
            Some(f) if f > prefix => f.to_vec(),
            _ => prefix.to_vec(),
        };
        let start = (kind, first);
        let mut out = Vec::new();
        let mut saw_expired = false;
        for ((k, key), o) in self.objects.range(start..) {
            if *k != kind || !key.starts_with(prefix) {
                break;
            }
            if o.expires_at <= now {
                saw_expired = true;
                continue;
            }
            if o.quarantined {
                continue;
            }
            if !keep(key) {
                continue;
            }
            out.push((key.clone(), o.version));
            if out.len() >= MAX_LIST_RESULTS {
                break;
            }
        }
        if saw_expired {
            self.sweep_expired(now);
        }
        out
    }

    /// 管理 GUI 用: 種類を指定して保管中の全エントリを走査する。
    /// 隔離中・期限切れも含む(表示側で `expires_at` と `quarantined` を見る)。
    pub fn for_each_kind(&self, kind: u64, mut f: impl FnMut(&[u8], &StoredObject)) {
        for ((k, key), o) in self.objects.range((kind, Vec::new())..) {
            if *k != kind {
                break;
            }
            f(key, o);
        }
    }

    /// ストア内のオブジェクト数(テスト用)。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.objects.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn total_bytes_quota_enforced() {
        let mut store = ObjectStore::new();
        let per = MAX_OBJECT_LEN;
        let fit = MAX_TOTAL_OBJECT_BYTES / (per + 8);
        for i in 0..fit as u64 {
            store
                .put(1, &i.to_be_bytes(), 1, vec![0u8; per], 2000, 1000)
                .unwrap();
        }
        assert!(matches!(
            store.put(1, b"overflow", 1, vec![0u8; per], 2000, 1000),
            Err(DeliveryError::CapacityExceeded)
        ));
        // 期限切れの掃除で容量が戻る。
        assert!(store
            .put(1, b"overflow", 1, vec![0u8; per], 5000, 3000)
            .is_ok());
        assert_eq!(store.total_bytes(), 8 + per);
    }

    #[test]
    fn version_update_accounts_bytes() {
        let mut store = ObjectStore::new();
        store.put(1, b"k", 1, vec![0u8; 100], 2000, 1000).unwrap();
        store.put(1, b"k", 2, vec![0u8; 10], 2000, 1000).unwrap();
        assert_eq!(store.total_bytes(), 1 + 10);
        assert!(store.get(1, b"k", 2000).is_none());
        assert_eq!(store.total_bytes(), 0);
    }

    #[test]
    fn list_sweeps_expired_entries() {
        let mut store = ObjectStore::new();
        for i in 0..32u32 {
            store
                .put(1, &i.to_be_bytes(), 1, vec![0u8; 4], 1005, 1000)
                .unwrap();
        }
        assert_eq!(store.len(), 32);
        // 期限切れ後に list を呼ぶと空を返しつつ期限切れ残骸を掃除する。
        let res = store.list(1, &[], 1010);
        assert!(res.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(store.total_bytes(), 0);
    }

    #[test]
    fn expired_floor_does_not_block_put() {
        // 攻撃者が巨大版番号で敷いた床は、期限切れ後に put しただけで解除される。
        let mut store = ObjectStore::new();
        store.put(1, b"victim", u64::MAX, b"junk".to_vec(), 2000, 1000).unwrap();
        assert!(store.put(1, b"victim", 1, b"real".to_vec(), 9000, 3000).is_ok());
        assert_eq!(store.get(1, b"victim", 3000).unwrap(), (1, b"real".to_vec()));
        assert_eq!(store.total_bytes(), 6 + 4);
    }

    #[test]
    fn oversized_key_rejected() {
        let mut store = ObjectStore::new();
        assert!(matches!(
            store.put(1, &[0u8; MAX_OBJECT_KEY_LEN + 1], 1, b"v".to_vec(), 2000, 1000),
            Err(DeliveryError::CapacityExceeded)
        ));
    }

    #[test]
    fn excessive_ttl_rejected() {
        let mut store = ObjectStore::new();
        // 90 日を超える期限は拒否(version-floor DoS の時間制限)。
        assert!(matches!(
            store.put(1, b"k", 1, b"v".to_vec(), 1000 + MAX_OBJECT_TTL_SECS + 1, 1000),
            Err(DeliveryError::ObjectExpired)
        ));
        // 上限以内は受理される。
        assert!(store
            .put(1, b"k", 1, b"v".to_vec(), 1000 + MAX_OBJECT_TTL_SECS, 1000)
            .is_ok());
    }

    #[test]
    fn put_get_roundtrip() {
        let mut store = ObjectStore::new();
        store.put(1, b"key", 1, b"obj".to_vec(), 2000, 1000).unwrap();
        let (ver, obj) = store.get(1, b"key", 1000).unwrap();
        assert_eq!(ver, 1);
        assert_eq!(obj, b"obj");
    }

    #[test]
    fn rollback_rejected() {
        let mut store = ObjectStore::new();
        store.put(1, b"key", 5, b"v5".to_vec(), 2000, 1000).unwrap();
        // 同版は拒否。
        assert!(store.put(1, b"key", 5, b"v5x".to_vec(), 2000, 1000).is_err());
        // 巻き戻しも拒否。
        assert!(store.put(1, b"key", 4, b"v4".to_vec(), 2000, 1000).is_err());
        // より大きい版は受け付ける。
        store.put(1, b"key", 6, b"v6".to_vec(), 2000, 1000).unwrap();
        assert_eq!(store.get(1, b"key", 1000).unwrap().0, 6);
    }

    #[test]
    fn expiry_enforced() {
        let mut store = ObjectStore::new();
        store.put(1, b"key", 1, b"obj".to_vec(), 2000, 1000).unwrap();
        assert!(store.get(1, b"key", 2000).is_none());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn list_prefix_filtering_and_order() {
        let mut store = ObjectStore::new();
        store.put(4, b"aaa\x00\x00\x02", 1, b"p2".to_vec(), 9999, 1000).unwrap();
        store.put(4, b"aaa\x00\x00\x01", 1, b"p1".to_vec(), 9999, 1000).unwrap();
        store.put(4, b"bbb\x00\x00\x01", 1, b"px".to_vec(), 9999, 1000).unwrap();
        let keys = store.list(4, b"aaa", 1000);
        assert_eq!(keys.len(), 2);
        assert!(keys[0].0 < keys[1].0, "sorted ascending");
        // kind が違うものは混ざらない。
        assert!(store.list(1, b"aaa", 1000).is_empty());
    }

    #[test]
    fn oversized_rejected() {
        let mut store = ObjectStore::new();
        let big = vec![0u8; MAX_OBJECT_LEN + 1];
        assert!(store.put(1, b"k", 1, big, 2000, 1000).is_err());
    }

    #[test]
    fn expired_put_returns_object_expired() {
        let mut store = ObjectStore::new();
        // 既に期限切れのオブジェクトは ObjectExpired で拒否する。
        // 容量超過(CapacityExceeded)とは別の失敗なので区別できること。
        let err = store.put(1, b"k", 1, b"x".to_vec(), 1000, 1000);
        assert!(
            matches!(err, Err(DeliveryError::ObjectExpired)),
            "expired put must be ObjectExpired, got {err:?}"
        );
    }

    #[test]
    fn capacity_sweeps_expired_before_rejecting() {
        let mut store = ObjectStore::new();
        // 期限切れになるオブジェクトでストアを満杯にする。
        for i in 0..MAX_OBJECTS {
            let key = i.to_be_bytes().to_vec();
            store.put(1, &key, 1, b"x".to_vec(), 2000, 1000).unwrap();
        }
        // 時刻を進めてすべて期限切れにする。
        // 容量一杯でも期限切れが掃除され、新規保管は成功するはず。
        store.put(1, b"new", 1, b"x".to_vec(), 9999, 3000).unwrap();
    }

    #[test]
    fn capacity_rejects_when_nothing_expired() {
        let mut store = ObjectStore::new();
        for i in 0..MAX_OBJECTS {
            let key = i.to_be_bytes().to_vec();
            store.put(1, &key, 1, b"x".to_vec(), 9999, 1000).unwrap();
        }
        // すべて有効期限内なら掃除できず容量超過。
        let err = store.put(1, b"new", 1, b"x".to_vec(), 9999, 1000);
        assert!(matches!(err, Err(DeliveryError::CapacityExceeded)));
    }

    #[test]
    fn put_immutable_extends_expiry_regardless_of_version() {
        let mut store = ObjectStore::new();
        store.put_immutable(5, b"k", u64::MAX, b"v".to_vec(), 1010, 1000).unwrap();
        // 同じ内容: 低い版でも受理し、期限は長い方を保つ。
        store.put_immutable(5, b"k", 1, b"v".to_vec(), 5000, 1000).unwrap();
        store.put_immutable(5, b"k", 1, b"v".to_vec(), 1020, 1000).unwrap();
        assert!(store.get(5, b"k", 4999).is_some());
        // 同じ内容の再 put で版は上がらない。
        store.put_immutable(6, b"k", 1, b"v".to_vec(), 1010, 1000).unwrap();
        store.put_immutable(6, b"k", 99, b"v".to_vec(), 1020, 1000).unwrap();
        assert_eq!(store.get(6, b"k", 1001).map(|(v, _)| v), Some(1));
        store.put(6, b"k", 2, b"m".to_vec(), 1020, 1000).unwrap();
        // 異なる内容は通常の版規則に従う。
        assert!(store.put_immutable(5, b"k", 2, b"w".to_vec(), 2000, 1000).is_err());
        // 期限の上限は同じく適用する。
        assert!(store
            .put_immutable(5, b"k", 1, b"v".to_vec(), 1000 + MAX_OBJECT_TTL_SECS + 1, 1000)
            .is_err());
    }

    #[test]
    fn list_from_pages_within_prefix() {
        let mut store = ObjectStore::new();
        for i in 0u8..10 {
            store.put(4, &[b'a', i], 1, b"x".to_vec(), 2000, 1000).unwrap();
        }
        store.put(4, b"b0", 1, b"x".to_vec(), 2000, 1000).unwrap();
        let all = store.list_from(4, b"a", None, 1000);
        assert_eq!(all.len(), 10);
        let tail = store.list_from(4, b"a", Some(&[b'a', 7]), 1000);
        assert_eq!(tail.iter().map(|(k, _)| k[1]).collect::<Vec<_>>(), vec![7, 8, 9]);
        // 接頭辞の外(b...)は含めない。接頭辞より前の start は先頭からと同じ。
        assert_eq!(store.list_from(4, b"a", Some(b"0"), 1000).len(), 10);
    }
}
