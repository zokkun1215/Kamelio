//! CBOR 値の表現と、構築・検査のためのヘルパー。

/// kamelio CBOR プロファイルの値。
///
/// マップキーはテキストのみ(プロファイル制約)。
/// `Nint` は負の整数値そのものを保持する(例: -1, -1000)。
/// `Int` 型にしないのは、major type 0/1 の区別を表現レベルで明確にするため。
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// major type 0: 非負整数。
    Uint(u64),
    /// major type 1: 負整数(-1 以下の値)。
    Nint(i64),
    /// major type 2: バイト列。
    Bytes(Vec<u8>),
    /// major type 3: UTF-8 テキスト。
    Text(String),
    /// major type 4: 配列。
    Array(Vec<Value>),
    /// major type 5: テキストキーのマップ。エンコード時に canonical order でソートされる。
    Map(Vec<(String, Value)>),
    /// simple: 真偽値。
    Bool(bool),
    /// simple: null。
    Null,
}

impl Value {
    /// テキスト値を構築する。
    pub fn text(s: impl Into<String>) -> Value {
        Value::Text(s.into())
    }

    /// バイト列値を構築する。
    pub fn bytes(b: impl Into<Vec<u8>>) -> Value {
        Value::Bytes(b.into())
    }

    /// マップ値を構築する。キーは `&str` でも `String` でもよい。
    ///
    /// エンコードの canonical order(キーのバイト長→バイト順)で正規化して保持する。
    /// これにより構築順に依らず同じマップは同じ内部表現になり、`PartialEq` が
    /// 正しく機能する。重複キーはここでは排除せず、エンコード時にエラーとする。
    pub fn map<K: Into<String>>(entries: Vec<(K, Value)>) -> Value {
        let mut entries: Vec<(String, Value)> =
            entries.into_iter().map(|(k, v)| (k.into(), v)).collect();
        entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
        Value::Map(entries)
    }

    /// 整数値を構築する。負なら Nint、非負なら Uint になる。
    pub fn int(n: i64) -> Value {
        if n >= 0 {
            Value::Uint(n as u64)
        } else {
            Value::Nint(n)
        }
    }

    // --- 検査・取り出し ---

    pub fn as_uint(&self) -> Option<u64> {
        match self {
            Value::Uint(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// マップからキーで検索する。マップでない場合は None。
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k == key).map(|(_, v)| v))
    }

    /// マップからキーで検索し、uint として取り出す。
    pub fn get_uint(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(|v| v.as_uint())
    }

    /// マップからキーで検索し、バイト列として取り出す。
    pub fn get_bytes(&self, key: &str) -> Option<&[u8]> {
        self.get(key).and_then(|v| v.as_bytes())
    }

    /// マップからキーで検索し、テキストとして取り出す。
    pub fn get_text(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| v.as_text())
    }
}

/// 値ツリーのゼロ化。
///
/// 秘密鍵・チェーン鍵などを含むスナップショットの中間表現は
/// `Zeroizing<Value>` で保持し、破棄時にバイト列・テキストを確実に消去する。
/// (`Value` 自体に `Drop` を実装しないのは、パターンマッチでのムーブを
/// 妨げないため。秘密を含む値ツリーは呼び出し側で明示的に包む。)
impl zeroize::Zeroize for Value {
    fn zeroize(&mut self) {
        match self {
            Value::Uint(n) => n.zeroize(),
            Value::Nint(n) => n.zeroize(),
            Value::Bytes(b) => b.zeroize(),
            Value::Text(t) => t.zeroize(),
            Value::Array(items) => {
                for item in items.iter_mut() {
                    item.zeroize();
                }
                items.clear();
            }
            Value::Map(entries) => {
                for (k, v) in entries.iter_mut() {
                    k.zeroize();
                    v.zeroize();
                }
                entries.clear();
            }
            Value::Bool(b) => b.zeroize(),
            Value::Null => {}
        }
    }
}
