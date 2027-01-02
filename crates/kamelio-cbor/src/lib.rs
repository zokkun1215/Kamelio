//! kamelio-cbor — kamelio Deterministic CBOR プロファイルのコーデック。
//!
//! 概要書 §12.6: プロフィール・端末リスト・預け先リスト・公開投稿などの
//! 署名対象は Deterministic CBOR でエンコードする。署名の真正性はバイト列の
//! 一意性に依存するため、同じ論理値が常に同一のバイト列になることを保証する。
//!
//! ## kamelio CBOR プロファイル(RFC 7049 canonical form の厳格な部分集合)
//!
//! エンコーダ:
//! - 整数・長さは最短形式でのみ出力する
//! - 不定長アイテムは出力しない
//! - マップキーは canonical order(エンコード後の短い順→バイト順)に並べる
//! - マップキーはテキスト文字列のみ
//! - 浮動小数点・タグ・単純値(bool/null 以外)は出力しない
//!
//! デコーダ(§12.6 の拒否要件):
//! - 不定長アイテム・break コードを拒否する
//! - 最短形式でない整数・長さを拒否する
//! - 重複キーを拒否する
//! - テキスト以外のマップキーを拒否する
//! - 不正な UTF-8 を拒否する
//! - 浮動小数点・タグ・予約済み追加情報を拒否する
//! - トップレベル値の後の残余バイトを拒否する
//! - 深度・サイズの上限を強制する

mod error;
mod value;

pub use error::CborError;
pub use value::Value;

/// デフォルトの最大入力サイズ(4 MiB)。
/// 署名オブジェクトは通常数 KB まで。添付ファイル本体はこの形式でなく
/// 専用のチャンク暗号で扱う(概要書 §21.1)。
pub const DEFAULT_MAX_SIZE: usize = 4 * 1024 * 1024;

/// デフォルトの最大ネスト深度。
pub const DEFAULT_MAX_DEPTH: usize = 64;

// ---------------------------------------------------------------------------
// エンコード
// ---------------------------------------------------------------------------

/// canonical order でソートされたキーを持つか検査しながらエンコードする。
/// 同じ論理値は常に同じバイト列になる。
pub fn encode(value: &Value) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    encode_value(value, &mut out, 0)?;
    Ok(out)
}

/// 秘密素材を含む値をエンコードする。
///
/// 出力長を事前に計算して一度だけ確保するため、`Vec` の再確保で
/// 秘密のコピーが解放済みヒープに残ることがない。結果は破棄時に
/// ゼロ化される。スナップショット・セッション状態のエクスポートに使う。
pub fn encode_secret(value: &Value) -> Result<zeroize::Zeroizing<Vec<u8>>, CborError> {
    let len = encoded_len(value, 0)?;
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(len));
    encode_value(value, &mut out, 0)?;
    debug_assert_eq!(out.len(), len, "encoded_len must match encode_value");
    Ok(out)
}

/// head(major type + 引数)の最短形式でのバイト長。
fn head_len(n: u64) -> usize {
    if n <= 23 {
        1
    } else if n <= 0xff {
        2
    } else if n <= 0xffff {
        3
    } else if n <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// エンコード後のバイト長を計算する(`encode_value` と同一規則)。
fn encoded_len(value: &Value, depth: usize) -> Result<usize, CborError> {
    if depth > DEFAULT_MAX_DEPTH {
        return Err(CborError::DepthLimit);
    }
    let len = match value {
        Value::Uint(n) => head_len(*n),
        Value::Nint(n) => {
            if *n >= 0 {
                return Err(CborError::IntegerOverflow);
            }
            head_len((-1i128 - *n as i128) as u64)
        }
        Value::Bytes(b) => head_len(b.len() as u64) + b.len(),
        Value::Text(t) => head_len(t.len() as u64) + t.len(),
        Value::Array(items) => {
            let mut total = head_len(items.len() as u64);
            for item in items {
                total = total
                    .checked_add(encoded_len(item, depth + 1)?)
                    .ok_or(CborError::SizeLimit)?;
            }
            total
        }
        Value::Map(entries) => {
            let mut total = head_len(entries.len() as u64);
            for (k, v) in entries {
                let vlen = encoded_len(v, depth + 1)?;
                total = total
                    .checked_add(head_len(k.len() as u64) + k.len())
                    .and_then(|t| t.checked_add(vlen))
                    .ok_or(CborError::SizeLimit)?;
            }
            total
        }
        Value::Bool(_) | Value::Null => 1,
    };
    Ok(len)
}

fn encode_value(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), CborError> {
    if depth > DEFAULT_MAX_DEPTH {
        return Err(CborError::DepthLimit);
    }
    match value {
        Value::Uint(n) => encode_uint_head(0, *n, out),
        Value::Nint(n) => {
            // major type 1 のエンコード引数は x = -1 - n。
            // Nint は負値のみを表す。非負値が混入した場合は符号あいまいさになるため拒否する。
            // i128 経由で i64::MIN でもオーバーフローしない。
            if *n >= 0 {
                return Err(CborError::IntegerOverflow);
            }
            let x = (-1i128 - *n as i128) as u64;
            encode_uint_head(1, x, out);
        }
        Value::Bytes(b) => {
            encode_uint_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            encode_uint_head(3, t.len() as u64, out);
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(items) => {
            encode_uint_head(4, items.len() as u64, out);
            for item in items {
                encode_value(item, out, depth + 1)?;
            }
        }
        Value::Map(entries) => {
            // canonical order: キーのエンコード列が短い順、同長ならバイト順。
            let mut keyed: Vec<(Vec<u8>, &Value)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let mut kb = Vec::with_capacity(k.len() + 5);
                encode_uint_head(3, k.len() as u64, &mut kb);
                kb.extend_from_slice(k.as_bytes());
                keyed.push((kb, v));
            }
            keyed.sort_by(|a, b| canonical_key_cmp(&a.0, &b.0));
            for w in keyed.windows(2) {
                if w[0].0 == w[1].0 {
                    return Err(CborError::DuplicateKey);
                }
            }
            encode_uint_head(5, keyed.len() as u64, out);
            for (kb, v) in keyed {
                out.extend_from_slice(&kb);
                encode_value(v, out, depth + 1)?;
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
    Ok(())
}

/// RFC 7049 §3.9 canonical ordering: 短いキーが先、同長ならバイトの辞書順。
fn canonical_key_cmp(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// major type と値を最短形式で書き出す。
fn encode_uint_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let mt = major << 5;
    if n <= 23 {
        out.push(mt | n as u8);
    } else if n <= 0xff {
        out.push(mt | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(mt | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(mt | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

// ---------------------------------------------------------------------------
// デコード
// ---------------------------------------------------------------------------

/// 信頼できない/ネットワーク入力のデフォルトのノード予算: 入力 8 バイトあたり 1 ノード。
/// 平坦な配列で Value ツリーを何十倍にも増幅させられないようにする。
pub const UNTRUSTED_NODE_BYTES_DIVISOR: usize = 8;
/// 小さい入力でも通常の小さなオブジェクトは読める最低ノード数。
pub const MIN_UNTRUSTED_NODE_BUDGET: usize = 128;
/// 信頼できる Vault/アプリデータ/ローカル状態向けの密な状態(スナップショットの
/// 連番配列など)のノード予算: 入力 2 バイトあたり 1 ノード。
pub const TRUSTED_NODE_BYTES_DIVISOR: usize = 2;
/// 信頼できるデコードの最低ノード数(従来の下限)。
pub const MIN_TRUSTED_NODE_BUDGET: usize = 1024;

fn untrusted_node_budget(len: usize) -> usize {
    (len / UNTRUSTED_NODE_BYTES_DIVISOR).max(MIN_UNTRUSTED_NODE_BUDGET)
}

fn trusted_node_budget(len: usize) -> usize {
    (len / TRUSTED_NODE_BYTES_DIVISOR).max(MIN_TRUSTED_NODE_BUDGET)
}

/// デフォルトの上限でデコードする(信頼できない入力を想定し、ノード予算は厳格)。
pub fn decode(bytes: &[u8]) -> Result<Value, CborError> {
    decode_with_limits(bytes, DEFAULT_MAX_SIZE, DEFAULT_MAX_DEPTH)
}

/// 上限を指定してデコードする。厳格モード(プロファイル適合のみ受理)。
/// ノード予算は信頼できない入力を想定して厳格(入力 8 バイトあたり 1 ノード)。
pub fn decode_with_limits(
    bytes: &[u8],
    max_size: usize,
    max_depth: usize,
) -> Result<Value, CborError> {
    decode_with_node_budget(bytes, max_size, max_depth, untrusted_node_budget(bytes.len()))
}

/// 上限とノード予算を明示してデコードする(厳格)。
/// 高いノード予算は信頼できる Vault/アプリデータ/ローカル状態のデコードにだけ使うこと。
pub fn decode_with_node_budget(
    bytes: &[u8],
    max_size: usize,
    max_depth: usize,
    node_budget: usize,
) -> Result<Value, CborError> {
    let mut dec = Decoder::new(bytes, max_size, max_depth, node_budget)?;
    let v = dec.decode_value(0)?;
    if dec.pos != bytes.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(v)
}

/// 上限を指定してデコードし、値ツリーを破棄時にゼロ化する(信頼できる Vault/アプリデータ/
/// ローカル状態向け。既存のスナップショットの密な連番配列を読めるよう、ノード予算は
/// 入力 2 バイトあたり 1 ノード)。**未信頼のネットワーク入力には使わないこと** —
/// ネットワーク入力には [`decode_secret_strict_with_limits`] を使う。
/// デコード途中で失敗した場合も、それまでに作られた配列・マップの partial tree は
/// デコーダ内のガードがゼロ化する。
pub fn decode_secret_with_limits(
    bytes: &[u8],
    max_size: usize,
    max_depth: usize,
) -> Result<zeroize::Zeroizing<Value>, CborError> {
    decode_secret_with_node_budget(bytes, max_size, max_depth, trusted_node_budget(bytes.len()))
}

/// 上限とノード予算を明示してデコードし、値ツリーを破棄時にゼロ化する。
pub fn decode_secret_with_node_budget(
    bytes: &[u8],
    max_size: usize,
    max_depth: usize,
    node_budget: usize,
) -> Result<zeroize::Zeroizing<Value>, CborError> {
    let mut dec = Decoder::new(bytes, max_size, max_depth, node_budget)?;
    let v = zeroize::Zeroizing::new(dec.decode_value(0)?);
    if dec.pos != bytes.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(v)
}

/// 信頼できない/ネットワーク入力を厳格なノード予算でデコードし、値ツリーを
/// 破棄時にゼロ化する。
pub fn decode_secret_strict_with_limits(
    bytes: &[u8],
    max_size: usize,
    max_depth: usize,
) -> Result<zeroize::Zeroizing<Value>, CborError> {
    decode_secret_with_node_budget(bytes, max_size, max_depth, untrusted_node_budget(bytes.len()))
}

/// 信頼できる Vault/アプリデータ/ローカル状態向けのデコード(値ツリーはゼロ化)。
/// 密な連番配列を含むスナップショットを読むため、ノード予算は信頼側の既定を使う。
pub fn decode_trusted_with_limits(
    bytes: &[u8],
    max_size: usize,
    max_depth: usize,
) -> Result<zeroize::Zeroizing<Value>, CborError> {
    decode_secret_with_limits(bytes, max_size, max_depth)
}

struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
    max_depth: usize,
    /// 値ノード(スカラー・配列要素・マップのキー/値)の残り予算。
    /// 入力 1 バイトあたり 1/8 ノードを基準に置き、平坦な大量要素配列で
    /// メモリを何十倍にも増幅させられないようにする。
    remaining_nodes: usize,
}

/// 再帰デコードの途中でエラーになったとき、完了済みの子要素をゼロ化するガード。
/// 成功時は `into_inner` で中身を返し、ガードには空の Vec だけが残る。
struct ValuesGuard(Vec<Value>);

impl ValuesGuard {
    fn push(&mut self, v: Value) {
        self.0.push(v);
    }

    fn into_inner(mut self) -> Vec<Value> {
        core::mem::take(&mut self.0)
    }
}

impl Drop for ValuesGuard {
    fn drop(&mut self) {
        for v in &mut self.0 {
            zeroize::Zeroize::zeroize(v);
        }
        self.0.clear();
    }
}

struct EntriesGuard(Vec<(String, Value)>);

impl EntriesGuard {
    fn push(&mut self, entry: (String, Value)) {
        self.0.push(entry);
    }

    fn into_inner(mut self) -> Vec<(String, Value)> {
        core::mem::take(&mut self.0)
    }
}

impl Drop for EntriesGuard {
    fn drop(&mut self) {
        for (k, v) in &mut self.0 {
            zeroize::Zeroize::zeroize(k);
            zeroize::Zeroize::zeroize(v);
        }
        self.0.clear();
    }
}

impl<'a> Decoder<'a> {
    fn new(
        input: &'a [u8],
        max_size: usize,
        max_depth: usize,
        node_budget: usize,
    ) -> Result<Self, CborError> {
        if input.len() > max_size {
            return Err(CborError::SizeLimit);
        }
        Ok(Self {
            input,
            pos: 0,
            max_depth,
            remaining_nodes: node_budget,
        })
    }

    fn take_node(&mut self) -> Result<(), CborError> {
        if self.remaining_nodes == 0 {
            return Err(CborError::SizeLimit);
        }
        self.remaining_nodes -= 1;
        Ok(())
    }

    fn byte(&mut self) -> Result<u8, CborError> {
        let b = *self.input.get(self.pos).ok_or(CborError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        if self.input.len() - self.pos < n {
            return Err(CborError::UnexpectedEof);
        }
        let s = &self.input[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// major type の head を読み、(major, 値) を返す。
    /// 最短形式でないエンコードは拒否する。
    fn read_head(&mut self) -> Result<(u8, u64), CborError> {
        let ib = self.byte()?;
        let major = ib >> 5;
        let info = ib & 0x1f;
        match info {
            0..=23 => Ok((major, info as u64)),
            24 => {
                let n = self.byte()? as u64;
                if n <= 23 {
                    return Err(CborError::NonMinimalEncoding);
                }
                Ok((major, n))
            }
            25 => {
                let b = self.take(2)?;
                let n = u16::from_be_bytes([b[0], b[1]]) as u64;
                if n <= 0xff {
                    return Err(CborError::NonMinimalEncoding);
                }
                Ok((major, n))
            }
            26 => {
                let b = self.take(4)?;
                let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64;
                if n <= 0xffff {
                    return Err(CborError::NonMinimalEncoding);
                }
                Ok((major, n))
            }
            27 => {
                let b = self.take(8)?;
                let n = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                if n <= 0xffff_ffff {
                    return Err(CborError::NonMinimalEncoding);
                }
                Ok((major, n))
            }
            // 28-30 は予約、31 は不定長。いずれもプロファイルでは拒否。
            _ => Err(CborError::IndefiniteOrReserved),
        }
    }

    fn decode_value(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > self.max_depth {
            return Err(CborError::DepthLimit);
        }
        self.take_node()?;
        // simple 値は head とは別処理なので先読みする。
        let ib = *self.input.get(self.pos).ok_or(CborError::UnexpectedEof)?;
        let major = ib >> 5;
        match major {
            0 => {
                let (_, n) = self.read_head()?;
                Ok(Value::Uint(n))
            }
            1 => {
                let (_, x) = self.read_head()?;
                // 値 = -1 - x。i64 に収まること。
                if x > i64::MAX as u64 {
                    return Err(CborError::IntegerOverflow);
                }
                Ok(Value::Nint(-1 - x as i64))
            }
            2 => {
                let (_, len) = self.read_head()?;
                let len = usize::try_from(len).map_err(|_| CborError::SizeLimit)?;
                let b = self.take(len)?;
                Ok(Value::Bytes(b.to_vec()))
            }
            3 => {
                let (_, len) = self.read_head()?;
                let len = usize::try_from(len).map_err(|_| CborError::SizeLimit)?;
                let b = self.take(len)?;
                let s = core::str::from_utf8(b).map_err(|_| CborError::InvalidUtf8)?;
                Ok(Value::Text(s.to_string()))
            }
            4 => {
                let (_, len) = self.read_head()?;
                let len = usize::try_from(len).map_err(|_| CborError::SizeLimit)?;
                if len > self.input.len() - self.pos {
                    // 要素数は残りバイト数を超えられない(各要素最低 1 バイト)。
                    return Err(CborError::SizeLimit);
                }
                let mut items = ValuesGuard(Vec::with_capacity(len.min(1024)));
                for _ in 0..len {
                    let item = self.decode_value(depth + 1)?;
                    items.push(item);
                }
                Ok(Value::Array(items.into_inner()))
            }
            5 => {
                let (_, len) = self.read_head()?;
                let len = usize::try_from(len).map_err(|_| CborError::SizeLimit)?;
                if len > (self.input.len() - self.pos) / 2 {
                    // 各エントリはキー・値で最低 2 バイト。
                    return Err(CborError::SizeLimit);
                }
                let mut entries = EntriesGuard(Vec::with_capacity(len.min(512)));
                let mut prev_key: Option<Vec<u8>> = None;
                for _ in 0..len {
                    // キーはテキストのみ。raw bytes を保存して canonical order を検査する。
                    self.take_node()?;
                    let key_start = self.pos;
                    let kib = *self.input.get(self.pos).ok_or(CborError::UnexpectedEof)?;
                    if kib >> 5 != 3 {
                        return Err(CborError::NonTextKey);
                    }
                    let (_, klen) = self.read_head()?;
                    let klen = usize::try_from(klen).map_err(|_| CborError::SizeLimit)?;
                    let kb = self.take(klen)?;
                    let key_bytes = self.input[key_start..self.pos].to_vec();
                    let s = core::str::from_utf8(kb).map_err(|_| CborError::InvalidUtf8)?;
                    if let Some(prev) = &prev_key {
                        match canonical_key_cmp(prev, &key_bytes) {
                            core::cmp::Ordering::Less => {}
                            core::cmp::Ordering::Equal => return Err(CborError::DuplicateKey),
                            core::cmp::Ordering::Greater => {
                                return Err(CborError::NonCanonicalKeyOrder)
                            }
                        }
                    }
                    prev_key = Some(key_bytes);
                    let v = self.decode_value(depth + 1)?;
                    entries.push((s.to_string(), v));
                }
                Ok(Value::Map(entries.into_inner()))
            }
            // major 6(タグ)はプロファイル外。major は 3 ビットなので 0..=7 のみ。
            // 未信頼入力経路にパニック分岐を残さないため、網羅は Err で閉じる。
            7 => {
                self.pos += 1;
                match ib {
                    0xf4 => Ok(Value::Bool(false)),
                    0xf5 => Ok(Value::Bool(true)),
                    0xf6 => Ok(Value::Null),
                    // 浮動小数点・その他の単純値・break はプロファイル外。
                    _ => Err(CborError::UnsupportedType),
                }
            }
            _ => Err(CborError::UnsupportedType),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(v: &Value) {
        let enc = encode(v).unwrap();
        let dec = decode(&enc).unwrap();
        assert_eq!(&dec, v, "roundtrip failed for {:?}", v);
    }

    #[test]
    fn roundtrip_scalars() {
        rt(&Value::Uint(0));
        rt(&Value::Uint(23));
        rt(&Value::Uint(24));
        rt(&Value::Uint(0xff));
        rt(&Value::Uint(0x100));
        rt(&Value::Uint(0xffff));
        rt(&Value::Uint(0x10000));
        rt(&Value::Uint(u64::MAX));
        rt(&Value::Nint(-1));
        rt(&Value::Nint(-24));
        rt(&Value::Nint(-1000));
        rt(&Value::Nint(i64::MIN));
        rt(&Value::Bytes(vec![]));
        rt(&Value::Bytes(vec![1, 2, 3]));
        rt(&Value::Text(String::new()));
        rt(&Value::Text("kamelio".into()));
        rt(&Value::Text("日本語テキスト".into()));
        rt(&Value::Bool(true));
        rt(&Value::Bool(false));
        rt(&Value::Null);
    }

    #[test]
    fn roundtrip_nested() {
        let v = Value::map(vec![
            ("name", Value::text("alice")),
            ("age", Value::Uint(30)),
            ("tags", Value::Array(vec![Value::text("x"), Value::text("y")])),
            (
                "nested",
                Value::map(vec![("z", Value::Null), ("a", Value::Uint(1))]),
            ),
        ]);
        rt(&v);
    }

    #[test]
    fn canonical_examples_rfc7049() {
        // RFC 7049 の例: 0 -> 0x00, 23 -> 0x17, 24 -> 0x1818
        assert_eq!(encode(&Value::Uint(0)).unwrap(), [0x00]);
        assert_eq!(encode(&Value::Uint(23)).unwrap(), [0x17]);
        assert_eq!(encode(&Value::Uint(24)).unwrap(), [0x18, 0x18]);
        assert_eq!(encode(&Value::Uint(1000)).unwrap(), [0x19, 0x03, 0xe8]);
        assert_eq!(encode(&Value::Nint(-1)).unwrap(), [0x20]);
        assert_eq!(encode(&Value::Nint(-1000)).unwrap(), [0x39, 0x03, 0xe7]);
        assert_eq!(encode(&Value::Bool(false)).unwrap(), [0xf4]);
        assert_eq!(encode(&Value::Null).unwrap(), [0xf6]);
    }

    #[test]
    fn map_keys_sorted_canonically() {
        // "aa"(2) < "b"(1) ではない: 短い方が先。canonical order では "b" < "aa"。
        let v = Value::map(vec![
            ("aa", Value::Uint(1)),
            ("b", Value::Uint(2)),
            ("a", Value::Uint(3)),
        ]);
        let enc = encode(&v).unwrap();
        // a(1) b(1) aa(2) の順。ヘッダ a3 + ("a"=61 61) ...
        let pos_a = enc.windows(2).position(|w| w == [0x61, 0x61]).unwrap();
        let pos_b = enc.windows(2).position(|w| w == [0x61, 0x62]).unwrap();
        let pos_aa = enc
            .windows(3)
            .position(|w| w == [0x62, 0x61, 0x61])
            .unwrap();
        assert!(pos_a < pos_b);
        assert!(pos_b < pos_aa);
    }

    #[test]
    fn deterministic_encoding() {
        // 構築順が違ってもエンコードは同一。
        let a = Value::map(vec![("x", Value::Uint(1)), ("y", Value::Uint(2))]);
        let b = Value::map(vec![("y", Value::Uint(2)), ("x", Value::Uint(1))]);
        assert_eq!(encode(&a).unwrap(), encode(&b).unwrap());
    }

    #[test]
    fn reject_nonminimal_integer() {
        // 0x1800 = uint 0 を 1 バイト拡張でエンコード(非最短)。
        assert_eq!(decode(&[0x18, 0x00]), Err(CborError::NonMinimalEncoding));
        // 0x1a00000010 = uint 16 を 4 バイトで(非最短)。
        assert_eq!(
            decode(&[0x1a, 0x00, 0x00, 0x00, 0x10]),
            Err(CborError::NonMinimalEncoding)
        );
    }

    #[test]
    fn reject_indefinite_length() {
        // 不定長バイト列・配列・マップ・break。
        assert_eq!(decode(&[0x5f, 0xff]), Err(CborError::IndefiniteOrReserved));
        assert_eq!(decode(&[0x9f, 0xff]), Err(CborError::IndefiniteOrReserved));
        assert_eq!(decode(&[0xbf, 0xff]), Err(CborError::IndefiniteOrReserved));
    }

    #[test]
    fn reject_duplicate_keys() {
        // {"a":1,"a":2} — a1 61 61 01 61 61 02
        let bytes = [0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02];
        assert_eq!(decode(&bytes), Err(CborError::DuplicateKey));
    }

    #[test]
    fn reject_unsorted_keys() {
        // {"b":1,"a":2} — canonical order 違反("a" < "b")。
        let bytes = [0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02];
        assert_eq!(decode(&bytes), Err(CborError::NonCanonicalKeyOrder));
    }

    #[test]
    fn reject_non_text_key() {
        // {1: 2} — a1 01 02
        assert_eq!(decode(&[0xa1, 0x01, 0x02]), Err(CborError::NonTextKey));
    }

    #[test]
    fn reject_trailing_bytes() {
        assert_eq!(decode(&[0x00, 0x00]), Err(CborError::TrailingBytes));
    }

    #[test]
    fn reject_float_and_tags() {
        // float16 0.0 = f9 0000
        assert_eq!(decode(&[0xf9, 0x00, 0x00]), Err(CborError::UnsupportedType));
        // tag 0 = c0
        assert_eq!(decode(&[0xc0, 0x00]), Err(CborError::UnsupportedType));
    }

    #[test]
    fn reject_invalid_utf8() {
        // text(1) = 0x61 + invalid utf8 0xff
        assert_eq!(decode(&[0x61, 0xff]), Err(CborError::InvalidUtf8));
    }

    #[test]
    fn reject_truncated() {
        assert_eq!(decode(&[]), Err(CborError::UnexpectedEof));
        assert_eq!(decode(&[0x18]), Err(CborError::UnexpectedEof));
        // bytes(5) だが中身がない
        assert_eq!(decode(&[0x45, 0x01]), Err(CborError::UnexpectedEof));
    }

    #[test]
    fn depth_limit_enforced() {
        // 深くネストした配列。
        let mut bytes = vec![0x81; 200]; // array(1) x 200
        bytes.push(0x00);
        assert_eq!(decode(&bytes), Err(CborError::DepthLimit));
    }

    #[test]
    fn size_limit_enforced() {
        let big = vec![0u8; 5 * 1024 * 1024];
        assert_eq!(decode(&big), Err(CborError::SizeLimit));
    }

    #[test]
    fn node_budget_rejects_flat_array_amplification() {
        // 1 バイト/要素の平坦配列で Value ツリーのメモリを増幅させられない。
        let bytes = encode(&Value::Array(vec![Value::Uint(0); 100_000])).unwrap();
        assert!(bytes.len() > 100_000);
        assert!(matches!(
            decode(&bytes),
            Err(CborError::SizeLimit)
        ));
        assert!(matches!(
            decode_with_limits(&bytes, DEFAULT_MAX_SIZE, DEFAULT_MAX_DEPTH),
            Err(CborError::SizeLimit)
        ));
        assert!(matches!(
            decode_secret_strict_with_limits(&bytes, DEFAULT_MAX_SIZE, DEFAULT_MAX_DEPTH),
            Err(CborError::SizeLimit)
        ));
        // 通常の小さな値は予算内で読める。
        let small = encode(&Value::Array(vec![Value::Uint(0); 16])).unwrap();
        assert!(decode(&small).is_ok());
        // スナップショットの ahead(最大 4096 件の整数列)のような密な配列は
        // 信頼できるパス(trusted dense decode)では読めるが、未信頼の既定では拒否する。
        let ahead = encode(&Value::map(vec![(
            "ahead",
            Value::Array((1000u64..5096).map(Value::Uint).collect()),
        )]))
        .unwrap();
        assert!(decode(&ahead).is_err());
        assert!(decode_trusted_with_limits(&ahead, DEFAULT_MAX_SIZE, DEFAULT_MAX_DEPTH).is_ok());
        assert!(decode_secret_with_limits(&ahead, DEFAULT_MAX_SIZE, DEFAULT_MAX_DEPTH).is_ok());
    }

    #[test]
    fn encode_secret_matches_encode() {
        let v = Value::map(vec![
            ("k", Value::bytes(vec![7u8; 300])),
            ("n", Value::Nint(-70000)),
            ("u", Value::Uint(u64::MAX)),
            ("t", Value::text("x".repeat(70000))),
            (
                "a",
                Value::Array(vec![Value::Null, Value::Bool(true), Value::map(vec![("z", Value::Uint(24))])]),
            ),
        ]);
        let plain = encode(&v).unwrap();
        let secret = encode_secret(&v).unwrap();
        assert_eq!(&plain[..], &secret[..]);
        // 事前確保どおりで再確保が起きていない(容量 == 長さ)。
        assert_eq!(secret.capacity(), secret.len());
    }

    #[test]
    fn value_zeroize_clears_tree() {
        use zeroize::Zeroize;
        let mut v = Value::map(vec![
            ("secret", Value::bytes(vec![0xAA; 32])),
            ("nested", Value::Array(vec![Value::bytes(vec![0xBB; 16])])),
        ]);
        v.zeroize();
        assert_eq!(v, Value::Map(vec![]));
    }

    #[test]
    fn oversized_declared_counts_rejected() {
        // 配列 2^32 要素を宣言するが中身がない: 事前確保前に拒否される。
        assert_eq!(
            decode(&[0x9a, 0xff, 0xff, 0xff, 0xff]),
            Err(CborError::SizeLimit)
        );
        // マップ 2^32 エントリ宣言。
        assert_eq!(
            decode(&[0xba, 0xff, 0xff, 0xff, 0xff]),
            Err(CborError::SizeLimit)
        );
        // バイト列 2^63 長の宣言(usize 範囲内でも残りバイト不足で EOF)。
        assert!(decode(&[0x5b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn duplicate_keys_rejected_at_encode() {
        let v = Value::Map(vec![
            ("a".into(), Value::Uint(1)),
            ("a".into(), Value::Uint(2)),
        ]);
        assert_eq!(encode(&v), Err(CborError::DuplicateKey));
    }
}
