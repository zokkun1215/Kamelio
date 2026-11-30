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
use std::collections::HashMap;

/// オブジェクトの最大サイズ(256 KiB)。
///
/// プロフィール・バンドルは小さいが、バンドルは PQ 鍵を含み
/// 数十 KiB になりうる。投稿は本文を小さく保つ前提。
pub const MAX_OBJECT_LEN: usize = 256 * 1024;
/// ストア全体のオブジェクト数上限。
pub const MAX_OBJECTS: usize = 65536;
/// 列挙の最大返却数。
pub const MAX_LIST_RESULTS: usize = 512;

/// 保管されたオブジェクト。
#[derive(Clone, Debug)]
pub struct StoredObject {
    pub version: u64,
    pub object: Vec<u8>,
    pub expires_at: u64,
}

/// 版管理つき公開オブジェクトストア。
pub struct ObjectStore {
    /// (kind, key) → オブジェクト。
    objects: HashMap<(u64, Vec<u8>), StoredObject>,
}

impl Default for ObjectStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ObjectStore {
    pub fn new() -> Self {
        ObjectStore {
            objects: HashMap::new(),
        }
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
        if object.len() > MAX_OBJECT_LEN {
            return Err(DeliveryError::CapacityExceeded);
        }
        if expires_at <= now {
            // 既に期限切れのものは保管しない。
            return Err(DeliveryError::CapacityExceeded);
        }
        let k = (kind, key.to_vec());
        if let Some(existing) = self.objects.get(&k) {
            if version <= existing.version {
                // 巻き戻し・同版の差し替えは拒否。
                return Err(DeliveryError::VersionRollback);
            }
        }
        if !self.objects.contains_key(&k) && self.objects.len() >= MAX_OBJECTS {
            return Err(DeliveryError::CapacityExceeded);
        }
        self.objects.insert(
            k,
            StoredObject {
                version,
                object,
                expires_at,
            },
        );
        Ok(())
    }

    /// オブジェクトを取得する。期限切れは除去して NotFound 相当。
    pub fn get(&mut self, kind: u64, key: &[u8], now: u64) -> Option<(u64, Vec<u8>)> {
        let k = (kind, key.to_vec());
        let expired = matches!(self.objects.get(&k), Some(o) if o.expires_at <= now);
        if expired {
            self.objects.remove(&k);
            return None;
        }
        self.objects.get(&k).map(|o| (o.version, o.object.clone()))
    }

    /// プレフィックスでキーを列挙する。(key, version) を昇順で返す。
    pub fn list(&mut self, kind: u64, prefix: &[u8], now: u64) -> Vec<(Vec<u8>, u64)> {
        // 期限切れを掃除しつつ集める。
        let expired: Vec<(u64, Vec<u8>)> = self
            .objects
            .iter()
            .filter(|(_, o)| o.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.objects.remove(&k);
        }
        let mut out: Vec<(Vec<u8>, u64)> = self
            .objects
            .iter()
            .filter(|((k, key), _)| *k == kind && key.starts_with(prefix))
            .map(|((_, key), o)| (key.clone(), o.version))
            .collect();
        out.sort();
        out.truncate(MAX_LIST_RESULTS);
        out
    }

    /// ストア内のオブジェクト数(テスト用)。
    pub fn len(&self) -> usize {
        self.objects.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
