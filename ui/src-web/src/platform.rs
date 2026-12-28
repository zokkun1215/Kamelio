//! ブラウザ版の platform(ui/src-tauri/src/platform.rs と同じ名前・同じ型)。
//!
//! - ファイル: Web Worker が開いた OPFS の同期アクセスハンドル 2 つ(`__kamelioHost.store*`)
//!   の上に、追記型の仮想ファイルシステムを作る。書き込みは追記してから flush し、
//!   成功を確かめてから返す(永続化規律: Vault の保存が確定してから送信する)。
//!   同期アクセスハンドルは同じオリジンの 1 つの Worker しか開けないので、
//!   2 つ目のタブは起動できない(単一インスタンスの保証を兼ねる)。
//! - 通信: ノードの HTTP 受け口(`POST /rpc`)へ同期 XHR(Worker 内なので許される)。
//! - スレッド: 作れないので、`spawn` は後回しのキューに積み、コマンドの応答を返した
//!   後に `run_deferred` が順に実行する。
//! - Tor: ブラウザ版は非対応(接続先は clearnet の直通/ゲートウェイのみ)。組み込み Tor(Arti)は
//!   デスクトップ版(ui/src-tauri/src/tor.rs)だけが使う。

use kamelio_net::BoxedNodeClient;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = __kamelioHost, js_name = storeRead)]
    fn host_store_read(slot: u32) -> Vec<u8>;
    #[wasm_bindgen(js_namespace = __kamelioHost, js_name = storeWrite)]
    fn host_store_write(slot: u32, at: f64, data: &[u8]) -> bool;
    #[wasm_bindgen(js_namespace = __kamelioHost, js_name = storeTruncate)]
    fn host_store_truncate(slot: u32, len: f64) -> bool;
    #[wasm_bindgen(js_namespace = __kamelioHost, js_name = rpc)]
    fn host_rpc(addr: &str, body: &[u8]) -> Option<Vec<u8>>;
    #[wasm_bindgen(js_namespace = __kamelioHost, js_name = lastRpcErrorKind)]
    fn host_rpc_error_kind() -> String;
    #[wasm_bindgen(js_namespace = __kamelioHost, js_name = lastRpcRttMs)]
    fn host_last_rpc_rtt_ms() -> u32;
    #[wasm_bindgen(js_namespace = __kamelioHost, js_name = nodeInfo)]
    fn host_node_info(addr: &str) -> Option<Vec<u8>>;
    #[wasm_bindgen(js_namespace = __kamelioHost, js_name = isInvocationHidden)]
    fn host_invocation_hidden() -> bool;
    #[wasm_bindgen(js_namespace = __kamelioHost, js_name = routeAvailable)]
    fn host_route_available(addr: &str) -> bool;
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    pub(crate) fn console_error(s: &str);
}

/// 単一インスタンスの保証(ブラウザ版では OPFS の同期ハンドルの専有が担う)。
pub struct InstanceLock;

pub const DIR_SYNC_FAILED: &str = "dir sync failed";

thread_local! {
    static ISOLATED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SEEDS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// 起動時の設定(配信元ノードが宣言した分離モード・配信元ノード自身のアドレス)。
pub fn configure(isolated: bool, seed: Option<String>) {
    ISOLATED.with(|c| c.set(isolated));
    SEEDS.with(|s| *s.borrow_mut() = seed.into_iter().collect());
}

pub fn isolated_mode() -> bool {
    ISOLATED.with(|c| c.get())
}

/// 実行中の呼び出しがバックグラウンド(非表示)のタブで始まったか。
pub fn invocation_hidden() -> bool {
    host_invocation_hidden()
}

pub fn extra_seeds() -> Vec<String> {
    SEEDS.with(|s| s.borrow().clone())
}

pub fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// 経過時間を測るための時刻(ミリ秒。`std::time::Instant` は wasm32 で使えない)。
pub fn monotonic_ms() -> u64 {
    web_sys::window()
        .and_then(|w| w.performance())
        .map(|p| p.now().max(0.0) as u64)
        .unwrap_or_else(|| js_sys::Date::now().max(0.0) as u64)
}

// ---------------------------------------------------------------------------
// 仮想ファイルシステム
// ---------------------------------------------------------------------------

const MAGIC: &[u8; 8] = b"KMLWEBV1";
const HEADER_LEN: u64 = 24;
const CHECK_LEN: usize = 8;
/// 1 件の上限(Vault の上限 16 MiB に余裕を持たせる)。
const MAX_RECORD: usize = 64 * 1024 * 1024;
const OP_PUT: u8 = 1;
const OP_DEL: u8 = 2;

fn check(data: &[u8]) -> [u8; CHECK_LEN] {
    let h = kamelio_crypto::hash::sha256(data);
    let mut out = [0u8; CHECK_LEN];
    out.copy_from_slice(&h[..CHECK_LEN]);
    out
}

fn header(gen: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER_LEN as usize);
    h.extend_from_slice(MAGIC);
    h.extend_from_slice(&gen.to_le_bytes());
    let c = check(&h);
    h.extend_from_slice(&c);
    h
}

fn parse_header(data: &[u8]) -> Option<u64> {
    if data.len() < HEADER_LEN as usize || &data[..8] != MAGIC {
        return None;
    }
    if check(&data[..16])[..] != data[16..24] {
        return None;
    }
    let mut g = [0u8; 8];
    g.copy_from_slice(&data[8..16]);
    Some(u64::from_le_bytes(g))
}

fn record(op: u8, path: &str, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(3 + path.len() + data.len());
    payload.push(op);
    payload.extend_from_slice(&(path.len() as u16).to_le_bytes());
    payload.extend_from_slice(path.as_bytes());
    payload.extend_from_slice(data);
    let mut rec = Vec::with_capacity(4 + payload.len() + CHECK_LEN);
    rec.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    let c = check(&payload);
    rec.extend_from_slice(&payload);
    rec.extend_from_slice(&c);
    rec
}

/// 記録の再生結果。
#[derive(Debug, PartialEq, Eq)]
enum Replay {
    /// 有効な末尾の位置(その先は書き込み中の中断で切れた残り)。
    End(usize),
    /// 完全な形の記録が壊れていて、その後ろにもデータがある(途中の破損)。
    /// 切り詰めると後ろの書き込み(新しい Vault)を捨てて巻き戻すことになるので扱わない。
    Damaged,
}

/// 先頭から有効な記録を適用する。
///
/// 書き込みは常に末尾への追記なので、中断で壊れうるのは最後の 1 件だけ。止まった記録が
/// 完全な長さを持ち、なおその後ろにデータが続くなら、途中が壊れている(巻き戻りの元)。
fn replay(data: &[u8], files: &mut BTreeMap<String, Vec<u8>>) -> Replay {
    let end = replay_until(data, files);
    let Some(len_bytes) = data.get(end..end + 4) else {
        return Replay::End(end);
    };
    let len = u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    // 長さフィールドが不正なのに後ろへデータが続く場合も、途中の破損であって
    // 末尾の書き込み途中ではない(正常な書き込みは先頭 4 バイトが正しい長さ)。
    if !(3..=MAX_RECORD).contains(&len) {
        return if end + 4 < data.len() {
            Replay::Damaged
        } else {
            Replay::End(end)
        };
    }
    // wasm32 の usize は 32 ビットなので、足し算は桁あふれさせない。
    let record_end = end.saturating_add(4).saturating_add(len).saturating_add(CHECK_LEN);
    // 完全な長さに届いているのに検査値が合わない記録も、壊れた記録として断る。
    // 末尾だからと切り詰めると直前の Vault 状態へ巻き戻り(ラチェット・ノンス再使用)。
    if record_end <= data.len() {
        Replay::Damaged
    } else {
        Replay::End(end)
    }
}

/// 有効な記録を順に適用し、止まった位置を返す。
fn replay_until(data: &[u8], files: &mut BTreeMap<String, Vec<u8>>) -> usize {
    let mut pos = HEADER_LEN as usize;
    loop {
        let Some(len_bytes) = data.get(pos..pos + 4) else {
            return pos;
        };
        let len = u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
        if !(3..=MAX_RECORD).contains(&len) {
            return pos;
        }
        let Some(payload) = data.get(pos + 4..pos + 4 + len) else {
            return pos;
        };
        let Some(c) = data.get(pos + 4 + len..pos + 4 + len + CHECK_LEN) else {
            return pos;
        };
        if check(payload)[..] != c[..] {
            return pos;
        }
        let op = payload[0];
        let plen = u16::from_le_bytes([payload[1], payload[2]]) as usize;
        let Some(path) = payload.get(3..3 + plen).and_then(|p| std::str::from_utf8(p).ok()) else {
            return pos;
        };
        let body = &payload[3 + plen..];
        match op {
            OP_PUT => {
                files.insert(path.to_owned(), body.to_vec());
            }
            OP_DEL => {
                files.remove(path);
            }
            _ => return pos,
        }
        pos += 4 + len + CHECK_LEN;
    }
}

struct Store {
    files: BTreeMap<String, Vec<u8>>,
    slot: u32,
    gen: u64,
    end: u64,
    /// 書き込みの失敗後、末尾の残骸を切り詰められなかった。以後は書き込まない
    /// (残骸の後ろに追記すると、次の起動で途中の破損と区別できなくなる)。
    broken: bool,
}

thread_local! {
    static STORE: RefCell<Option<Store>> = const { RefCell::new(None) };
    static DEFERRED: RefCell<Vec<Box<dyn FnOnce()>>> = RefCell::new(Vec::new());
}

const STORE_DAMAGED: &str =
    "保存領域が壊れています。「保存領域を初期化してやり直す」で最初からやり直せます(アカウントの復元にはリカバリーフレーズが必要です)";

/// 使うスロットと世代を選ぶ(見出しの正しい側のうち世代の大きい方。どちらも無ければ None)。
///
/// 見出しの読めるスロットが無いのに中身がある = 壊れている。初期化するとアカウントを
/// 黙って失うので断る(見出しより短い残骸は記録を含まない)。
fn pick_slot(slots: &[Vec<u8>; 2]) -> Result<Option<(u32, u64)>, &'static str> {
    let best = (0..2u32)
        .filter_map(|i| parse_header(&slots[i as usize]).map(|g| (i, g)))
        .max_by_key(|(_, g)| *g);
    if best.is_none() && slots.iter().any(|d| d.len() >= HEADER_LEN as usize) {
        return Err(STORE_DAMAGED);
    }
    Ok(best)
}

/// 保存領域を開いて中身を読み込む(起動時に 1 回)。
pub fn open_store() -> Result<(), String> {
    let slots = [host_store_read(0), host_store_read(1)];
    let store = match pick_slot(&slots)? {
        Some((slot, gen)) => {
            let data = &slots[slot as usize];
            let mut files = BTreeMap::new();
            let end = match replay(data, &mut files) {
                Replay::End(end) => end,
                Replay::Damaged => return Err(STORE_DAMAGED.into()),
            };
            // 途中で切れた末尾(書き込み中の中断)は切り詰める。
            if end < data.len() && !host_store_truncate(slot, end as f64) {
                return Err("storage truncate failed".into());
            }
            // 反対側(古い世代・中断した書き直しの残り)は空にする(巻き戻りの元を残さない)。
            let other = 1 - slot;
            if !slots[other as usize].is_empty() && !host_store_truncate(other, 0.0) {
                return Err("storage truncate failed".into());
            }
            Store {
                files,
                slot,
                gen,
                end: end as u64,
                broken: false,
            }
        }
        None => {
            if !host_store_truncate(0, 0.0) || !host_store_write(0, 0.0, &header(1)) {
                return Err("storage init failed".into());
            }
            Store {
                files: BTreeMap::new(),
                slot: 0,
                gen: 1,
                end: HEADER_LEN,
                broken: false,
            }
        }
    };
    STORE.with(|s| *s.borrow_mut() = Some(store));
    Ok(())
}

fn key(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn with_store<R>(f: impl FnOnce(&mut Store) -> R) -> Option<R> {
    STORE.with(|s| s.borrow_mut().as_mut().map(f))
}

fn append(st: &mut Store, rec: &[u8]) -> Result<(), String> {
    if st.broken {
        return Err("storage write failed".into());
    }
    if !host_store_write(st.slot, st.end as f64, rec) {
        // 途中まで書けた分は切り詰める。切り詰めにも失敗したら以後は書かない
        // (残骸は末尾に残るので、次の起動で書き込み中の中断として捨てられる)。
        if !host_store_truncate(st.slot, st.end as f64) {
            st.broken = true;
        }
        return Err("storage write failed".into());
    }
    st.end += rec.len() as u64;
    Ok(())
}

/// 反対側のスロットへ書き直した内容を書いた結果。
///
/// `KeepCurrent` は反対側に有効な見出しが残っていないので、現在のスロットへの
/// 追記を続けてよいことを表す。`Written` と取り違えると、空または古いスロットへ
/// 切り替えて保存データを失う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompactWrite {
    Written,
    KeepCurrent,
    Unsafe,
}

/// 反対側のスロットへ書き直す。`Written` のときだけ新しいスロットへ切り替えてよい。
fn write_compacted_slot(
    other: u32,
    gen: u64,
    body: &[u8],
    truncate: &mut dyn FnMut(u32, f64) -> bool,
    write: &mut dyn FnMut(u32, f64, &[u8]) -> bool,
) -> CompactWrite {
    if !truncate(other, 0.0) {
        // 反対側は古い世代のまま。今回の書き直しは始まっていないので続行してよい。
        return CompactWrite::KeepCurrent;
    }
    if write(other, HEADER_LEN as f64, body) && write(other, 0.0, &header(gen)) {
        return CompactWrite::Written;
    }
    // body または見出しの書き込みが失敗した。host_store_write が false を返しても
    // 見出しのバイト列が残っている可能性があるため、必ず空に戻す。
    if truncate(other, 0.0) {
        CompactWrite::KeepCurrent
    } else {
        CompactWrite::Unsafe
    }
}

/// 書き直し: 生存データだけを反対側に書き、最後に見出しを書いて切り替える。
/// 見出しを書く前に中断すれば、古い側がそのまま使われる。切り替えた後は古い側を
/// 空にする(残すと、新しい側の見出しが壊れたときに古い世代 = 巻き戻った Vault で
/// 起動してしまう。ラチェットの巻き戻りはノンスの再使用につながる)。
fn compact(st: &mut Store) {
    let live: u64 = st
        .files
        .iter()
        .map(|(p, d)| (4 + 3 + p.len() + d.len() + CHECK_LEN) as u64)
        .sum();
    if st.end <= live * 2 + 4 * 1024 * 1024 {
        return;
    }
    let other = 1 - st.slot;
    let mut body = Vec::with_capacity(live as usize);
    for (p, d) in &st.files {
        body.extend_from_slice(&record(OP_PUT, p, d));
    }
    let gen = st.gen + 1;
    let result = write_compacted_slot(
        other,
        gen,
        &body,
        &mut |slot, len| host_store_truncate(slot, len),
        &mut |slot, at, data| host_store_write(slot, at, data),
    );
    match result {
        CompactWrite::Written => {}
        CompactWrite::KeepCurrent => {
            // 反対側は空か未書き換えのまま。現在のスロットへ追記を続ける。
            return;
        }
        CompactWrite::Unsafe => {
            // 反対側の見出し残骸を消せなかった。古い側へ追記を続けると再起動で
            // 新しい世代側が選ばれて追記分が消えるため、以後の書き込みを止める。
            st.broken = true;
            return;
        }
    }
    let old = st.slot;
    st.slot = other;
    st.gen = gen;
    st.end = HEADER_LEN + body.len() as u64;
    // 失敗しても新しい側が使われる(世代が大きい)。次の書き直しで再び空にする。
    let _ = host_store_truncate(old, 0.0);
}

fn put(path: &Path, data: &[u8]) -> Result<(), String> {
    let k = key(path);
    if k.len() > u16::MAX as usize || data.len() + k.len() + 3 > MAX_RECORD {
        return Err("file too large".into());
    }
    let rec = record(OP_PUT, &k, data);
    with_store(|st| {
        append(st, &rec)?;
        st.files.insert(k, data.to_vec());
        compact(st);
        Ok(())
    })
    .unwrap_or_else(|| Err("storage not open".into()))
}

fn not_found() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::NotFound, "not found")
}

pub fn read(path: &Path) -> std::io::Result<Vec<u8>> {
    with_store(|st| st.files.get(&key(path)).cloned())
        .flatten()
        .ok_or_else(not_found)
}

pub fn read_to_string(path: &Path) -> std::io::Result<String> {
    String::from_utf8(read(path)?).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "utf8"))
}

pub fn write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    put(path, data).map_err(std::io::Error::other)
}

pub fn write_durable(path: &Path, data: &[u8]) -> Result<(), String> {
    put(path, data)
}

pub fn remove(path: &Path) -> std::io::Result<()> {
    let k = key(path);
    with_store(|st| {
        if !st.files.contains_key(&k) {
            return Err(not_found());
        }
        append(st, &record(OP_DEL, &k, &[])).map_err(std::io::Error::other)?;
        st.files.remove(&k);
        Ok(())
    })
    .unwrap_or_else(|| Err(not_found()))
}

pub fn exists(path: &Path) -> bool {
    with_store(|st| st.files.contains_key(&key(path))).unwrap_or(false)
}

pub fn list_dir_names(dir: &Path) -> Vec<String> {
    let dir = key(dir);
    let prefix = format!("{}/", dir.trim_end_matches('/'));
    with_store(|st| {
        st.files
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix))
            .filter(|rest| !rest.contains('/'))
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

pub fn write_user_file(_path: &Path, _data: &[u8]) -> Result<(), String> {
    Err("ブラウザ版では画面からダウンロードしてください".into())
}

pub fn acquire_instance_lock(_dir: &Path) -> Result<InstanceLock, String> {
    Ok(InstanceLock)
}

pub fn remove_stale_temp_files(_dir: &Path, _min_age: std::time::Duration) {}

// ---------------------------------------------------------------------------
// 後回しの処理(スレッドの代わり)
// ---------------------------------------------------------------------------

pub fn spawn(_name: &str, f: impl FnOnce() + Send + 'static) -> bool {
    DEFERRED.with(|q| q.borrow_mut().push(Box::new(f)));
    true
}

/// 後回しのキューに残っている処理があるか(Worker が小分けの再スケジュールに使う)。
pub fn has_deferred() -> bool {
    DEFERRED.with(|q| !q.borrow().is_empty())
}

/// 積まれた処理を 1 件だけ実行する。以前は最大 8 パス(実行中に積まれた分も含む)を
/// 一括で回していたため、裏の再公開や配布が前景の操作より先に長く占有しうる状態だった。
/// 残りは Worker が `has_deferred` を見て短いタイマーで次に回す。
pub fn run_deferred() {
    let task = DEFERRED.with(|q| {
        let mut q = q.borrow_mut();
        if q.is_empty() {
            None
        } else {
            Some(q.remove(0))
        }
    });
    if let Some(t) = task {
        t();
    }
}

// ---------------------------------------------------------------------------
// ノードへの接続
// ---------------------------------------------------------------------------

/// 書き込まれたフレームを、読み出しのときに HTTP で 1 往復して応答に差し替えるストリーム。
struct HttpStream {
    addr: String,
    out: Vec<u8>,
    inp: Vec<u8>,
    pos: usize,
}

impl Write for HttpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Read for HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.inp.len() {
            if self.out.is_empty() {
                return Ok(0);
            }
            let resp = host_rpc(&self.addr, &self.out).ok_or_else(|| {
                let kind = host_rpc_error_kind();
                match kind.as_str() {
                    "denied" => std::io::Error::other(kamelio_net::client::RELAY_DENIED_MSG),
                    "transient" => std::io::Error::other(kamelio_net::client::RELAY_TRANSIENT_MSG),
                    _ => std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "node unreachable",
                    ),
                }
            })?;
            self.out.clear();
            self.inp = resp;
            self.pos = 0;
        }
        let n = buf.len().min(self.inp.len() - self.pos);
        buf[..n].copy_from_slice(&self.inp[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// 接続が最初の要求まで通信しないか(同期 XHR は要求のたびに送る)。
pub const CONNECT_IS_LAZY: bool = true;

/// ノードへの通信経路が構成されているか。ゲートウェイ未確定や HTTPS ページから
/// 中継できないノードでは false になり、その間の失敗をノードの障害として記録しない。
pub fn node_route_available(addr: &str) -> bool {
    host_route_available(addr)
}

/// 直前の RPC(同期 XHR)が成功したときの応答時間(ミリ秒)。失敗時や計測なしは None。
pub fn last_rpc_rtt_ms() -> Option<u32> {
    let ms = host_last_rpc_rtt_ms();
    if ms > 0 { Some(ms) } else { None }
}

pub fn connect_clearnet(addr: &str) -> Result<BoxedNodeClient, String> {
    let stream = HttpStream {
        addr: addr.to_owned(),
        out: Vec::new(),
        inp: Vec::new(),
        pos: 0,
    };
    Ok(kamelio_net::NodeClient::over_stream(stream).boxed())
}

/// 指定ノードの `/kamelio-node.json` を取得して運営者情報を返す(ブラウザ版)。
/// 配信ノードのゲートウェイ経由(`/node-info?to=`)または直接 HTTP で取得する。
pub fn fetch_node_info(addr: &str) -> Option<kamelio_net::http::NodeInfo> {
    if !kamelio_delivery::routable_discovered_addr(addr) {
        return None;
    }
    let bytes = host_node_info(addr)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    kamelio_net::http::parse_node_info_json(text)
}

/// この実行環境で組み込み Tor(Arti)を使えるか(ブラウザ版では常に false)。
pub const TOR_SUPPORTED: bool = false;
/// Tor の準備がまだできていない(ブラウザ版では未使用)。
pub const TOR_NOT_READY: &str = "tor not ready";
/// Tor 自体が使えない(ブラウザ版では常にこれ)。
pub const TOR_UNAVAILABLE: &str = "tor unavailable";

/// 組み込み Tor の実行状態(UI 表示用。ブラウザ版では未対応)。
#[derive(Clone, Debug, serde::Serialize)]
pub struct TorRuntimeStatus {
    pub phase: String,
    pub percent: u8,
}

pub fn tor_warmup(_dir: &Path) {}
pub fn tor_stop() {}
pub fn tor_status() -> TorRuntimeStatus {
    TorRuntimeStatus {
        phase: "unsupported".into(),
        percent: 0,
    }
}
pub fn connect_tor(_addr: &str, _dir: &Path) -> Result<BoxedNodeClient, String> {
    Err(TOR_UNAVAILABLE.to_string())
}
pub fn fetch_node_info_tor(_addr: &str, _dir: &Path) -> Option<kamelio_net::http::NodeInfo> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_replay_and_stop_at_damage() {
        let mut data = header(3);
        data.extend_from_slice(&record(OP_PUT, "/kamelio/a", b"one"));
        data.extend_from_slice(&record(OP_PUT, "/kamelio/b", b"two"));
        data.extend_from_slice(&record(OP_DEL, "/kamelio/a", b""));
        let good = data.len();
        data.extend_from_slice(&record(OP_PUT, "/kamelio/c", b"three")[..10]);
        assert_eq!(parse_header(&data), Some(3));
        let mut files = BTreeMap::new();
        assert_eq!(replay(&data, &mut files), Replay::End(good));
        assert_eq!(files.len(), 1);
        assert_eq!(files.get("/kamelio/b").map(Vec::as_slice), Some(&b"two"[..]));
        // 検査値の壊れた記録で止まる。
        let mut bad = header(1);
        let mut r = record(OP_PUT, "/x", b"y");
        let last = r.len() - 1;
        r[last] ^= 1;
        bad.extend_from_slice(&r);
        let mut files = BTreeMap::new();
        assert_eq!(replay(&bad, &mut files), Replay::Damaged);
        assert!(files.is_empty());
        // 壊れた記録の後ろに続きがある = 途中の破損: 切り詰めずに断る(巻き戻り防止)。
        bad.extend_from_slice(&record(OP_PUT, "/z", b"newer"));
        let mut files = BTreeMap::new();
        assert_eq!(replay(&bad, &mut files), Replay::Damaged);
        // 長さフィールド自体が不正でも、後ろにデータがあれば途中の破損。
        let mut bad_len = header(1);
        let mut zero_len = record(OP_PUT, "/x", b"y");
        zero_len[..4].copy_from_slice(&0u32.to_le_bytes());
        bad_len.extend_from_slice(&zero_len);
        bad_len.extend_from_slice(&record(OP_PUT, "/z", b"newer"));
        let mut files = BTreeMap::new();
        assert_eq!(replay(&bad_len, &mut files), Replay::Damaged);
        // 見出しの検査。
        let mut h = header(9);
        h[9] ^= 1;
        assert_eq!(parse_header(&h), None);
    }

    #[test]
    fn slot_choice_prefers_newer_and_refuses_damage() {
        let empty: Vec<u8> = Vec::new();
        assert_eq!(pick_slot(&[empty.clone(), empty.clone()]), Ok(None));
        // 見出しより短い残骸(初期化の中断)は記録を含まないので初期化してよい。
        assert_eq!(pick_slot(&[vec![b'K'; 5], empty.clone()]), Ok(None));
        assert_eq!(pick_slot(&[header(2), header(3)]), Ok(Some((1, 3))));
        assert_eq!(pick_slot(&[header(4), header(3)]), Ok(Some((0, 4))));
        // 書き直しの中断(見出しの無い側)は無視して古い側を使う。
        let mut partial = vec![0u8; HEADER_LEN as usize];
        partial.extend_from_slice(&record(OP_PUT, "/a", b"x"));
        assert_eq!(pick_slot(&[header(5), partial.clone()]), Ok(Some((0, 5))));
        // どちらの見出しも読めないのに中身がある: 黙って初期化しない。
        let mut broken = header(5);
        broken[0] ^= 1;
        assert_eq!(pick_slot(&[broken, partial]), Err(STORE_DAMAGED));
    }

    #[test]
    fn compact_failure_clears_new_generation_header_or_blocks_writes() {
        let body = record(OP_PUT, "/kamelio/a", b"vault");
        fn put_at(buf: &mut Vec<u8>, at: usize, data: &[u8]) {
            if buf.len() < at + data.len() {
                buf.resize(at + data.len(), 0);
            }
            buf[at..at + data.len()].copy_from_slice(data);
        }

        // 見出しの書き込みが false を返しても実際には新しい世代の見出しが残る。
        // 掃除の truncate も失敗したら追記を止める(false)。
        let other = std::cell::RefCell::new(Vec::new());
        let mut truncate_calls = 0;
        let result = write_compacted_slot(
            1,
            7,
            &body,
            &mut |_slot, len| {
                truncate_calls += 1;
                if len == 0.0 && truncate_calls == 1 {
                    other.borrow_mut().clear();
                    true
                } else {
                    false
                }
            },
            &mut |_slot, at, data| {
                put_at(&mut other.borrow_mut(), at as usize, data);
                at != 0.0
            },
        );
        assert_eq!(result, CompactWrite::Unsafe);
        assert_eq!(parse_header(&other.borrow()), Some(7));

        // 掃除に成功すれば新しい見出しは消え、古いスロットへ追記を続けてよい。
        let other = std::cell::RefCell::new(Vec::new());
        let mut failed_header_once = false;
        let result = write_compacted_slot(
            1,
            7,
            &body,
            &mut |_slot, len| {
                if len == 0.0 {
                    other.borrow_mut().clear();
                }
                true
            },
            &mut |_slot, at, data| {
                put_at(&mut other.borrow_mut(), at as usize, data);
                if at == 0.0 && !failed_header_once {
                    failed_header_once = true;
                    false
                } else {
                    true
                }
            },
        );
        assert_eq!(result, CompactWrite::KeepCurrent);
        assert!(other.borrow().is_empty());

        // body の書き込み失敗でも掃除できれば続行、最初の truncate 失敗なら
        // 何も書いていないので続行。
        let other = std::cell::RefCell::new(Vec::new());
        let result = write_compacted_slot(
            1,
            7,
            &body,
            &mut |_slot, len| {
                if len == 0.0 {
                    other.borrow_mut().clear();
                }
                true
            },
            &mut |_slot, at, data| {
                put_at(&mut other.borrow_mut(), at as usize, data);
                false
            },
        );
        assert_eq!(result, CompactWrite::KeepCurrent);
        assert!(other.borrow().is_empty());

        let mut wrote = false;
        let result = write_compacted_slot(
            1,
            7,
            &body,
            &mut |_slot, _len| false,
            &mut |_slot, _at, _data| {
                wrote = true;
                true
            },
        );
        assert_eq!(result, CompactWrite::KeepCurrent);
        assert!(!wrote);

        // 全段階が成功したときだけ Written になる。
        let other = std::cell::RefCell::new(Vec::new());
        let result = write_compacted_slot(
            1,
            7,
            &body,
            &mut |_slot, len| {
                if len == 0.0 {
                    other.borrow_mut().clear();
                }
                true
            },
            &mut |_slot, at, data| {
                put_at(&mut other.borrow_mut(), at as usize, data);
                true
            },
        );
        assert_eq!(result, CompactWrite::Written);
        assert_eq!(parse_header(&other.borrow()), Some(7));
    }
}
