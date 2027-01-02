// タイムライン同期のフェーズ化実装(2026-12 高速化)。
//
// 従来は著者ごと・投稿 1 件ごとにノードとの往復が必要で、ブラウザ版(全ての往復が
// シリアルな HTTP)では新着確認 1 回に十数秒かかりうる状態だった。ここでは往復を
// 著者・端末をまたいで束ねる:
//
//   フェーズ A: 全著者のルート鍵・端末リスト(・プロフィール)をバッチ取得
//   フェーズ B: 全端末分のキー一覧をマルチ列挙で一括取得
//   フェーズ C: 検証候補の投稿オブジェクトをバッチ取得(検証は取得時にローカルで)
//   フェーズ D: カーソル遷移・連鎖検証は従来の純粋ロジック(advance_feed 等)を
//               そのまま使い、取得オラクルだけを差し替えて駆動する
//
// バッチを知らない古いノードには fetch_objects_verified / 列挙の中で従来の
// 1 件ずつの経路に落ちる。ごみキー耐性・巻き戻しゲート・署名検証の不変条件は
// 変えない(検証は全てローカルで、バッチは往復を束ねるだけ)。

use super::*;
use kamelio_core::objects::{DeviceList, ModFlag, PublicPost, SignedObject};
use std::collections::{BTreeSet, HashMap, HashSet};

/// 開始したアカウントの世代のままか。ネットワーク待ちの間に切り替わっていたら
/// 現在の Client の VersionGate や共有キャッシュを変更しない。
fn generation_current(state: &AppState, gen: u64) -> bool {
    state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
}

/// フェーズ A の結果(著者 1 人分の準備)。
struct AuthorSetup {
    account: AccountId,
    list: DeviceList,
    /// 投稿の検証対象端末: (device_id, 検証鍵, None=現役 / Some(max_seq_ex)=引退済み)。
    post_devices: Vec<([u8; 16], HybridVerifyingKey, Option<u64>)>,
}

/// 起点探し(新規・リセットした端末)で一括取得する最新キーの数。
///
/// 通常は最新 30 件の有効な投稿で起点が決まるので、余裕を見た分だけ先読みする。
/// 足りない分は従来どおり 1 件ずつ取り直す。以前は探索上限(300 + 32)件を
/// 端末ごとに先読みしており、初回同期だけで数千〜数万件の投稿を取りに行っていた。
const ANCHOR_PREFETCH_KEYS: usize = INITIAL_BACKFILL + 32;

/// フェーズ B の問い合わせ 1 件分(1 端末)。
struct DevQuery {
    author_hex: String,
    device_hex: String,
    device_id: [u8; 16],
    prefix: Vec<u8>,
    start: Vec<u8>,
    max_pages: usize,
}

/// 1 回分のタイムライン同期をフェーズ化して行い、著者ごとの結果を返す。
#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_round(
    state: &AppState,
    gen: u64,
    nodes: &[String],
    authors: &[String],
    cursors: &[FeedCursor],
    now: u64,
    want_profiles: bool,
    self_hex: &str,
    route: NetRoute,
) -> Vec<AuthorSync> {
    if !generation_current(state, gen) {
        return Vec::new();
    }
    let mut conns = NodeConns::new(state, nodes, route);

    // ---- フェーズ A: 端末リスト(とプロフィール)の一括取得 ----
    let setups = prefetch_device_lists(state, &mut conns, authors, now, gen);
    if !generation_current(state, gen) {
        return Vec::new();
    }
    let profiles = if want_profiles {
        prefetch_profiles(state, &mut conns, authors, self_hex, &setups)
    } else {
        HashMap::new()
    };
    if !generation_current(state, gen) {
        return Vec::new();
    }

    // ---- フェーズ B の問い合わせを組み立てる ----
    let fresh_cursor = |author_hex: &str, device_hex: &str| FeedCursor {
        author_hex: author_hex.to_string(),
        device_hex: device_hex.to_string(),
        next_key: 0,
        last_hash: [0u8; 32],
        next_seq: 0,
        unanchored: true,
        broken: false,
        search_below: u64::MAX,
    };
    let cursor_of = |author_hex: &str, device_hex: &str| -> FeedCursor {
        let found = cursors
            .iter()
            .find(|c| c.author_hex == author_hex && c.device_hex == device_hex)
            .cloned();
        match found {
            // 過去の版で分岐の印が残ったカーソルは、恒久停止をやめた現在の意味づけでは
            // ただの停滞なので、新しい端末と同じく最新からのやり直しに戻す。
            Some(c) if c.broken => fresh_cursor(author_hex, device_hex),
            Some(c) => c,
            None => fresh_cursor(author_hex, device_hex),
        }
    };
    let mut devs: Vec<DevQuery> = Vec::new();
    for author_hex in authors {
        let Some(setup) = setups.get(author_hex) else {
            continue;
        };
        for &(device_id, _, max_seq) in &setup.post_devices {
            let device_hex = hex_encode(&device_id);
            let existing = cursor_of(author_hex, &device_hex);
            if existing.broken {
                continue;
            }
            // 引退済み端末は max_sequence_exclusive 未満の連番しか持たない。
            // 既にそこまで挟み込み済みのカーソルなら、この先キーが増えることは
            // ないので一覧取得を省く(次の同期から要求が減る)。
            if let Some(max_ex) = max_seq {
                if existing.search_below == 0 && existing.next_seq >= max_ex {
                    continue;
                }
            }
            let prefix = [&setup.account[..], &device_id[..]].concat();
            // 前回の続きは同期位置から、起点探しは最初から(従来と同じ)。
            let (start, max_pages) = if existing.search_below == 0 {
                (
                    [&prefix[..], &existing.next_key.to_be_bytes()[..]].concat(),
                    2,
                )
            } else {
                (
                    [&prefix[..], &0u64.to_be_bytes()[..]].concat(),
                    MAX_LIST_PAGES,
                )
            };
            devs.push(DevQuery {
                author_hex: author_hex.clone(),
                device_hex,
                device_id,
                prefix,
                start,
                max_pages,
            });
        }
    }
    if !generation_current(state, gen) {
        return Vec::new();
    }
    let listings = prefetch_listings(&mut conns, &devs);

    // ---- フェーズ C: 投稿オブジェクトの一括取得 ----
    // 端末ごとに「この回に検証しうるキー」の窓を決めてバッチ取得する。
    // 窓の外にあるキーにオラクルが出会ったら、従来の 1 件ずつの経路で取り直す
    // (起点探しの長い尾だけなので稀)。
    let mut want_keys: Vec<Vec<u8>> = Vec::new();
    let mut windows: HashMap<(String, String), HashSet<u64>> = HashMap::new();
    for dq in &devs {
        let lkey = (dq.author_hex.clone(), dq.device_hex.clone());
        let Some(seqs) = listings.get(&lkey) else {
            windows.insert(lkey, HashSet::new());
            continue;
        };
        let existing = cursor_of(&dq.author_hex, &dq.device_hex);
        let mut window: HashSet<u64> = HashSet::new();
        if existing.search_below == 0 {
            // 前回の続き: 消費の上限(受理 100 + 失敗 16)を余裕で覆う分だけ。
            for &k in seqs.iter().filter(|&&k| k >= existing.next_key).take(128) {
                window.insert(k);
            }
        } else {
            // 起点探し: 新しい方から通常のバックフィル分だけ先読みする。
            // 足りない分(ごみや欠落が多い異常時)は探索ループが 1 件ずつ取り直す。
            for &k in seqs
                .iter()
                .rev()
                .filter(|&&k| k < existing.search_below)
                .take(ANCHOR_PREFETCH_KEYS)
            {
                window.insert(k);
            }
        }
        if let Some(setup) = setups.get(&dq.author_hex) {
            for &k in &window {
                want_keys.push(kamelio_client::social::post_key(
                    &setup.account,
                    &dq.device_id,
                    k,
                ));
            }
        }
        windows.insert((dq.author_hex.clone(), dq.device_hex.clone()), window);
    }
    // 検証はキーごとに(著者・端末・署名)。端末リストに載らない端末のものは通らない。
    // 削除の印は署名が無いので投稿としては検証できないが、ノードは著者の削除参照を
    // 確かめた鍵にしか置かない。ただし最初に応えたノードの(偽の)印で確定させると、
    // 悪意あるノードが本物の投稿を隠すのに使える — 印はごみや無応答と違って検証済み
    // として残り、後続の正直なノードを当たらなくなる唯一の応答だった。そこで印は
    // 目撃だけ記録して検証済みにはせず、全部のノードを当たっても本物が無かった鍵
    // だけを後から印に倒す(本物が残っていればそちらが必ず勝つ)。
    let tombstone_sightings: std::cell::RefCell<HashSet<Vec<u8>>> =
        std::cell::RefCell::new(HashSet::new());
    let key_verify = |key: &[u8], bytes: &[u8]| -> Option<FeedItem> {
        if key.len() != 56 {
            return None;
        }
        let mut author = [0u8; 32];
        author.copy_from_slice(&key[..32]);
        let mut device = [0u8; 16];
        device.copy_from_slice(&key[32..48]);
        let author_hex = hex_encode(&author);
        let setup = setups.get(&author_hex)?;
        let (_, vk, max_seq) = setup.post_devices.iter().find(|(id, _, _)| *id == device)?;
        if bytes == extras::DELETED_MARKER {
            tombstone_sightings.borrow_mut().insert(key.to_vec());
            return None;
        }
        let obj = SignedObject::<PublicPost>::decode_envelope(bytes).ok()?;
        obj.verify(vk).ok()?;
        (obj.payload.author_id == author
            && obj.payload.device_id == device
            && max_seq.is_none_or(|m| obj.payload.device_sequence < m))
            .then_some(FeedItem::Post(Box::new(obj)))
    };
    let (mut posts, posts_incomplete) = conns.fetch_objects_verified(
        kamelio_net::protocol::objkind::POST,
        &want_keys,
        &key_verify,
    );
    // 確かめ切れた回だけ、目撃のあった鍵を印に倒す。確かめられなかった回は
    // 欠けはすべて試し直しになるので、印も次回に確かめ直す(偽の印で欠落扱いを
    // 確定しない)。
    if !posts_incomplete {
        for k in tombstone_sightings.borrow().iter() {
            posts.entry(k.clone()).or_insert(FeedItem::Deleted);
        }
    }
    if !generation_current(state, gen) {
        return Vec::new();
    }

    // ---- フェーズ C2: 著者の ModFlag の取得・署名検証 ----
    let mod_flags = prefetch_mod_flags(state, &mut conns, authors, &setups, now, gen);
    if !generation_current(state, gen) {
        return Vec::new();
    }

    // ---- フェーズ D: カーソル遷移(従来のロジックをオラクル差し替えで駆動) ----
    let mut out: Vec<AuthorSync> = Vec::new();
    for author_hex in authors {
        let mut sync = AuthorSync {
            author_hex: author_hex.clone(),
            cursors: Vec::new(),
            posts: Vec::new(),
            valid_devices: None,
            post_valid_devices: None,
            device_list_version: None,
            profile: None,
            entries: Vec::new(),
            mod_flags: mod_flags.get(author_hex).cloned().unwrap_or_default(),
        };
        let Some(setup) = setups.get(author_hex) else {
            out.push(sync);
            continue;
        };
        if let Some(p) = profiles.get(author_hex) {
            sync.profile = Some(p.clone());
        }
        sync.valid_devices = Some(
            setup
                .list
                .devices
                .iter()
                .map(|d| hex_encode(&d.device_id))
                .collect(),
        );
        sync.post_valid_devices = Some(
            setup
                .post_devices
                .iter()
                .map(|(id, _, max_seq)| (hex_encode(id), *max_seq))
                .collect(),
        );
        sync.entries = setup.list.devices.clone();
        sync.device_list_version = Some(setup.list.version);
        for &(device_id, ref vk, max_seq) in &setup.post_devices {
            let device_hex = hex_encode(&device_id);
            // 署名・著者・端末の検査に通るものだけを候補にする(引退済み端末は上限連番未満のみ)。
            let account = setup.account;
            let check = |b: &[u8]| -> Option<SignedObject<PublicPost>> {
                let obj = SignedObject::<PublicPost>::decode_envelope(b).ok()?;
                obj.verify(vk).ok()?;
                (obj.payload.author_id == account
                    && obj.payload.device_id == device_id
                    && max_seq.is_none_or(|m| obj.payload.device_sequence < m))
                    .then_some(obj)
            };
            let lkey = (author_hex.clone(), device_hex.clone());
            let window = windows.get(&lkey).cloned().unwrap_or_default();
            let mut memo: HashMap<u64, Result<FeedItem, ()>> = HashMap::new();
            let posts_ref = &posts;
            let mut fetch = move |conns: &mut NodeConns, k: u64| -> Result<FeedItem, ()> {
                memo.entry(k)
                    .or_insert_with(|| {
                        if window.contains(&k) {
                            // 事前取得の対象だったキー。検証済み(投稿か印)ならそれ、無ければ
                            // 在なかった(確かめられなかったときは次回に回す)。
                            let key = kamelio_client::social::post_key(&account, &device_id, k);
                            if let Some(item) = posts_ref.get(&key) {
                                return Ok(item.clone());
                            }
                            return if posts_incomplete {
                                Err(())
                            } else {
                                Ok(FeedItem::Hole)
                            };
                        }
                        // 窓の外(起点探しの長い尾)。従来の経路で取り直す。
                        let key = kamelio_client::social::post_key(&account, &device_id, k);
                        conns.fetch_post_item(&key, &check)
                    })
                    .clone()
            };
            let existing = cursor_of(author_hex, &device_hex);
            if existing.broken {
                continue;
            }
            let (mut cur, candidates) = if existing.search_below == 0 {
                // 前回の続き。
                let Some(seqs) = listings.get(&lkey) else {
                    sync.cursors.push(existing);
                    continue;
                };
                let seqs: Vec<u64> = seqs
                    .iter()
                    .copied()
                    .filter(|&k| k >= existing.next_key)
                    .collect();
                (existing, seqs)
            } else {
                // 起点探し(ロジックは従来と同じ)。
                let Some(seqs) = listings.get(&lkey) else {
                    continue;
                };
                let mut cur = existing;
                let mut verified = 0usize;
                let mut start_key = None;
                let mut last_scanned = None;
                let mut exhausted = false;
                for (attempts, &k) in seqs
                    .iter()
                    .rev()
                    .filter(|&&k| k < cur.search_below)
                    .enumerate()
                {
                    if verified >= INITIAL_BACKFILL {
                        break;
                    }
                    if attempts >= MAX_VERIFY_ATTEMPTS {
                        exhausted = true;
                        break;
                    }
                    last_scanned = Some(k);
                    if matches!(
                        fetch(&mut conns, k),
                        Ok(FeedItem::Post(ref o)) if key_matches(k, &o.payload)
                    ) {
                        verified += 1;
                        start_key = Some(k);
                    }
                }
                match start_key {
                    Some(k) => {
                        cur.next_key = k;
                        cur.search_below = 0;
                    }
                    None if exhausted => {
                        cur.search_below = last_scanned.unwrap_or(0).max(1);
                        sync.cursors.push(cur);
                        continue;
                    }
                    None => continue,
                }
                let cands: Vec<u64> = seqs
                    .iter()
                    .copied()
                    .filter(|&k| k >= cur.next_key)
                    .collect();
                (cur, cands)
            };
            let accepted = advance_feed(&mut cur, &candidates, MAX_SYNC_PER_DEVICE, |k| {
                fetch(&mut conns, k)
            });
            for (key, p) in accepted {
                sync.posts.push(CachedPost {
                    id: hex_encode(&p.post_id),
                    author_hex: author_hex.clone(),
                    device_hex: device_hex.clone(),
                    body: p.content.chars().take(4096).collect(),
                    at: p.created_at,
                    created_at: p.created_at,
                    key_seq: key,
                    device_sequence: p.device_sequence,
                    refs: social::sanitize_refs(&p.attachment_refs),
                    cw: social::sanitize_cw(p.cw.as_deref()),
                    poll: p.poll.clone(),
                    poll_known: true,
                });
            }
            sync.cursors.push(cur);
        }
        out.push(sync);
    }
    out
}

/// ModFlag の端末検証失敗が内容アドレスの鍵ごとに negative cache できるか。
/// 端末リスト文脈の失敗は、端末リスト更新後に成功しうるので残さない。
fn mod_flag_verify_failure_is_permanent(
    error: kamelio_client::moderation::ModFlagVerifyError,
) -> bool {
    matches!(
        error,
        kamelio_client::moderation::ModFlagVerifyError::InvalidObject
    )
}

/// ある著者について、既に検証済み・不正確定として取り直さない ModFlag キー。
fn mod_flag_skip_keys(state: &AppState, author_hex: &str, list_version: u64) -> HashSet<Vec<u8>> {
    let mut skip_keys: HashSet<Vec<u8>> = HashSet::new();
    if let Ok(d) = state.app_data.lock() {
        for f in d.mod_flags.iter().filter(|f| f.author_hex == author_hex) {
            if let Some(key) = hex_decode(&f.key) {
                if key.len() == kamelio_client::moderation::MOD_FLAG_KEY_LEN {
                    skip_keys.insert(key);
                }
            }
        }
    }
    if let Ok(bad) = state.mod_flag_bad_keys.lock() {
        skip_keys.extend(bad.iter().cloned());
    }
    // 端末リスト文脈の失敗は、この端末リスト版の間だけ再検証しない。
    // 端末が追加・失効されて版が進めば skip 対象から外れ、1 回だけ確かめ直す。
    if let Ok(bad) = state.mod_flag_context_bad_keys.lock() {
        skip_keys.extend(
            bad.iter()
                .filter(|(_, version)| **version == list_version)
                .map(|(key, _)| key.clone()),
        );
    }
    skip_keys
}

/// ModFlag 一覧の再開カーソル(プロセス内)。大量のデコイでノードの一覧先頭が
/// 埋められても、同期をまたいで続きから走査できるようにする。
/// キーは (viewer アカウント, 著者, ノードアドレス)。端末リスト版が変わったら
/// 破棄して端末検証のやり直しを効かせる。件数は有界(超過時は全破棄で安全側)。
struct ModFlagContinuation {
    list_version: u64,
    cursor: Vec<u8>,
}

const MAX_MOD_FLAG_CONTINUATIONS: usize = 8192;

type ModFlagContinuationKey = (String, String, String);
type ModFlagContinuationMap = HashMap<ModFlagContinuationKey, ModFlagContinuation>;

fn mod_flag_continuations() -> &'static std::sync::Mutex<ModFlagContinuationMap> {
    static MAP: std::sync::OnceLock<std::sync::Mutex<ModFlagContinuationMap>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn mod_flag_viewer_hex(state: &AppState) -> String {
    state
        .client
        .lock()
        .ok()
        .and_then(|c| {
            c.as_ref()
                .map(|client| hex_encode(&client.account().account_id()))
        })
        .unwrap_or_default()
}

fn mod_flag_continuation_get(
    viewer_hex: &str,
    author_hex: &str,
    node_addr: &str,
    list_version: u64,
) -> Option<Vec<u8>> {
    let key = (
        viewer_hex.to_string(),
        author_hex.to_string(),
        node_addr.to_string(),
    );
    let Ok(mut map) = mod_flag_continuations().lock() else {
        return None;
    };
    let current = map.get(&key).map(|entry| {
        if entry.list_version == list_version {
            Some(entry.cursor.clone())
        } else {
            None
        }
    });
    match current {
        Some(Some(cursor)) => Some(cursor),
        Some(None) => {
            map.remove(&key);
            None
        }
        None => None,
    }
}

fn mod_flag_continuation_set(
    viewer_hex: &str,
    author_hex: &str,
    node_addr: &str,
    list_version: u64,
    cursor: Option<Vec<u8>>,
) {
    let key = (
        viewer_hex.to_string(),
        author_hex.to_string(),
        node_addr.to_string(),
    );
    let Ok(mut map) = mod_flag_continuations().lock() else {
        return;
    };
    match cursor {
        Some(cursor) if cursor.len() <= kamelio_client::moderation::MOD_FLAG_KEY_LEN + 1 => {
            if !map.contains_key(&key) && map.len() >= MAX_MOD_FLAG_CONTINUATIONS {
                map.clear();
            }
            map.insert(
                key,
                ModFlagContinuation {
                    list_version,
                    cursor,
                },
            );
        }
        _ => {
            map.remove(&key);
        }
    }
}

/// 1 回の同期で ModFlag の問い合わせに使うノード数の上限。
/// 実効ノードは最大 16 台あるため、全台へ毎同期問い合わせるのを避ける。
/// ノードは同期ごとに巡回窓で選び、続く同期で全台を一巡する。
const MAX_MOD_FLAG_NODES_PER_SYNC: usize = 4;

/// ModFlag のノード巡回位置(プロセス内・同期ごとに窓の台数だけ進む)。
/// 状態を持たないので、負のキャッシュと違い同じ端末リスト版でも新着フラグは
/// 次の同期で必ず問い合わせ直す(取りこぼしを TTL に依存させない)。
static MOD_FLAG_NODE_ROTATION: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// 台数が上限以下なら全台、超えるなら `rotation` から連続する
/// `MAX_MOD_FLAG_NODES_PER_SYNC` 台を巡回窓として返す。
fn mod_flag_node_window(len: usize, rotation: usize) -> Vec<usize> {
    if len <= MAX_MOD_FLAG_NODES_PER_SYNC {
        return (0..len).collect();
    }
    let start = rotation % len;
    (0..MAX_MOD_FLAG_NODES_PER_SYNC)
        .map(|offset| (start + offset) % len)
        .collect()
}

/// 巡回位置 `rotation` から作る順列。`len <= MAX_MOD_FLAG_NODES_PER_SYNC` でも
/// 順序を rotation で回す(全台を含むことは保つ)。予算切れで窓の途中までしか
/// 処理できなかったとき、次回は未処理のノードから再開するため。
fn mod_flag_node_order(len: usize, rotation: usize) -> Vec<usize> {
    if len == 0 {
        return Vec::new();
    }
    let start = rotation % len;
    let count = len.min(MAX_MOD_FLAG_NODES_PER_SYNC);
    (0..count).map(|offset| (start + offset) % len).collect()
}

/// この同期の巡回窓を読む(まだ巡回位置は進めない)。処理後に
/// `advance_mod_flag_node_rotation` で実際に処理できた台数ぶんだけ進める。
fn peek_mod_flag_node_window(len: usize) -> Vec<usize> {
    let rotation = MOD_FLAG_NODE_ROTATION.load(std::sync::atomic::Ordering::Relaxed);
    mod_flag_node_order(len, rotation)
}

/// 実際に処理できたノード台数(`completed`)ぶんだけ巡回位置を進める。
/// 窓の台数を一括で進めると、予算切れで未処理のまま残った窓の後ろの
/// ノードが次同期の窓から外れて永久に飛ばされうる。完了台数ぶんだけ進めれば、
/// 次同期の窓は中断した窓の残りから始まり、通常時は ceil(N/4) 同期で一巡する。
fn advance_mod_flag_node_rotation(completed: usize) {
    if completed == 0 {
        return;
    }
    let _ = MOD_FLAG_NODE_ROTATION.fetch_update(
        std::sync::atomic::Ordering::Relaxed,
        std::sync::atomic::Ordering::Relaxed,
        |rotation| Some(next_mod_flag_node_rotation(rotation, completed)),
    );
}

/// 予算切れで中断したときも、未処理ノードを次同期の先頭に戻すための
/// 巡回位置計算(純粋関数。テストから直接シミュレートする)。
fn next_mod_flag_node_rotation(rotation: usize, completed: usize) -> usize {
    rotation.wrapping_add(completed.min(MAX_MOD_FLAG_NODES_PER_SYNC))
}

#[allow(dead_code)]
fn next_mod_flag_node_window(len: usize) -> Vec<usize> {
    let rotation = MOD_FLAG_NODE_ROTATION
        .fetch_add(MAX_MOD_FLAG_NODES_PER_SYNC, std::sync::atomic::Ordering::Relaxed);
    mod_flag_node_window(len, rotation)
}

/// 全著者分の ModFlag キー一覧を `list_objects_multi` でまとめて確認し、
/// 新しいキーがあり得る著者だけを返す。0 件の著者が多い通常時は、著者ごとに
/// 1 往復していた問い合わせをノードあたり 1 回にまとめる。
/// 問い合わせるノードは `nodes`(同期ごとの巡回窓)に限定する。
/// 古いノード(`NodeError`)や形の合わない応答では None を返し、従来の経路に任せる。
fn batch_mod_flag_authors(
    state: &AppState,
    conns: &mut NodeConns,
    authors: &[String],
    setups: &HashMap<String, AuthorSetup>,
    skips: &HashMap<String, HashSet<Vec<u8>>>,
    nodes: &[usize],
) -> Option<HashSet<String>> {
    use kamelio_net::protocol::{MAX_MULTI_PER_PREFIX, MAX_MULTI_PREFIXES};
    let eligible: Vec<(&String, &AuthorSetup)> = authors
        .iter()
        .filter_map(|a| setups.get(a).map(|s| (a, s)))
        .collect();
    if eligible.is_empty() {
        return Some(HashSet::new());
    }
    let mut need: HashSet<String> = HashSet::new();
    let mut any_answered = false;
    // 窓に含まれる全ノードを問い合わせる(新しい鍵を見つけたノードが 2 台出た
    // 時点で打ち切ると、同じ窓の後ろのノードにだけ置かれた別著者のフラグを
    // 同じ同期で取りこぼす)。
    for &i in nodes {
        let Some(addr) = conns.addrs.get(i).cloned() else {
            continue;
        };
        let node_bad: Option<HashSet<Vec<u8>>> = state
            .mod_flag_node_bad_keys
            .lock()
            .ok()
            .and_then(|m| m.get(&addr).cloned());
        let mut node_answered = false;
        let mut node_failed = false;
        for chunk in eligible.chunks(MAX_MULTI_PREFIXES) {
            let Some(c) = conns.get(i) else {
                node_failed = true;
                break;
            };
            let items: Vec<(Vec<u8>, Option<Vec<u8>>)> = chunk
                .iter()
                .map(|(_, setup)| (setup.account.to_vec(), None))
                .collect();
            let results = match c.list_objects_multi(kamelio_net::protocol::objkind::MOD_FLAG, &items) {
                Ok(r) => r,
                Err(kamelio_net::client::NetError::NodeError(_)) => return None,
                Err(e) => {
                    conns.mark_error(i, Some(&e));
                    node_failed = true;
                    break;
                }
            };
            if results.len() != chunk.len() {
                return None;
            }
            node_answered = true;
            any_answered = true;
            for ((author_hex, _), keys) in chunk.iter().zip(results) {
                if keys.is_empty() {
                    continue;
                }
                // 上限いっぱい返った著者は続きがあるかもしれないので従来経路で確かめる。
                if keys.len() >= MAX_MULTI_PER_PREFIX {
                    need.insert((*author_hex).to_string());
                    continue;
                }
                let skip = skips.get(*author_hex);
                let has_new = keys.iter().any(|(k, _)| {
                    !skip.is_some_and(|s| s.contains(k))
                        && !node_bad.as_ref().is_some_and(|b| b.contains(k))
                });
                if has_new {
                    need.insert((*author_hex).to_string());
                }
            }
        }
        if node_failed {
            if node_answered {
                // 一部チャンクだけ確認して残りを落とすとフラグを取りこぼす。従来経路に任せる。
                return None;
            }
            // 最初のチャンクで繋がらなかっただけのノードはスキップして次のノードを当たる。
            continue;
        }
    }
    any_answered.then_some(need)
}

/// フェーズ C2: 直接フォロー中の著者が公開した ModFlag を取り、端末リストで署名検証する。
/// フラグ自体は不変なので、ここで確かめたものは以後の表示判定に使える。
///
/// ここでの件数・バイト数はプロトコルの保持上限ではなく、1 回の同期で使う
/// CPU/帯域の硬い予算。内容から不正と確定した不変オブジェクトの鍵は
/// セッション内で negative cache し、次の同期で再検証しない。
fn prefetch_mod_flags(
    state: &AppState,
    conns: &mut NodeConns,
    authors: &[String],
    setups: &HashMap<String, AuthorSetup>,
    now: u64,
    gen: u64,
) -> HashMap<String, Vec<StoredModFlag>> {
    const MAX_NEGATIVE_MOD_FLAG_KEYS: usize = 8192;
    const MAX_NEGATIVE_MOD_FLAG_NODE_KEYS: usize = 8192;
    const MAX_NEGATIVE_MOD_FLAG_CONTEXT_KEYS: usize = 8192;

    let mut out: HashMap<String, Vec<StoredModFlag>> = HashMap::new();
    if !generation_current(state, gen) {
        return out;
    }
    let mut round_budget = kamelio_client::moderation::ModFlagFetchBudget::for_round();
    let mut skips: HashMap<String, HashSet<Vec<u8>>> = HashMap::new();
    for author_hex in authors {
        if let Some(setup) = setups.get(author_hex) {
            skips.insert(
                author_hex.clone(),
                mod_flag_skip_keys(state, author_hex, setup.list.version),
            );
        }
    }
    let viewer_hex = mod_flag_viewer_hex(state);
    let node_len = conns.addrs.len();
    // この同期で問い合わせるノード集合(巡回窓)。batch と著者ごとの取得で
    // 同じ集合を使い、batch が新しい鍵を見つけたノードを取得側でも必ず当たる。
    let nodes = peek_mod_flag_node_window(node_len);
    // 実際に処理できた窓内ノード数。予算切れで後ろのノードを飛ばしたぶんは
    // 巡回位置を進めず、次同期で残りから再開する。
    let mut completed_nodes = nodes.len();
    let batch_need = batch_mod_flag_authors(state, conns, authors, setups, &skips, &nodes);
    for author_hex in authors {
        if !generation_current(state, gen) {
            return out;
        }
        if round_budget.exhausted() {
            break;
        }
        if let Some(need) = &batch_need {
            if !need.contains(author_hex) {
                continue;
            }
        }
        let Some(setup) = setups.get(author_hex) else {
            continue;
        };
        let mut skip_keys: HashSet<Vec<u8>> = skips.get(author_hex).cloned().unwrap_or_default();

        let mut account_budget = kamelio_client::moderation::ModFlagFetchBudget::for_account();
        let mut objects: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        let mut bad_keys = Vec::new();
        let mut context_bad_keys = Vec::new();
        // 同じ巡回窓の全ノードから集める。フラグを返した 2 ノードで打ち切ると、
        // 窓の後ろのノードにだけ置かれたフラグを取りこぼす。
        for (pos, &i) in nodes.iter().enumerate() {
            if account_budget.exhausted() || round_budget.exhausted() {
                // ここから後ろのノードは未処理。巡回位置をこの位置より先へ進めない。
                completed_nodes = completed_nodes.min(pos);
                break;
            }
            let Some(addr) = conns.addrs.get(i).cloned() else {
                continue;
            };
            // ノード固有の不正(内容アドレスに合わない応答)は、そのノードへの再取得だけを止める。
            let mut node_skip_keys = skip_keys.clone();
            if let Ok(bad) = state.mod_flag_node_bad_keys.lock() {
                if let Some(keys) = bad.get(&addr) {
                    node_skip_keys.extend(keys.iter().cloned());
                }
            }
            let cursor = mod_flag_continuation_get(
                &viewer_hex,
                author_hex,
                &addr,
                setup.list.version,
            );
            let Some(c) = conns.get(i) else { continue };
            match kamelio_client::moderation::fetch_mod_flag_objects_limited_report_from(
                c,
                &setup.account,
                cursor.as_deref(),
                &node_skip_keys,
                &mut account_budget,
                &mut round_budget,
            ) {
                Ok(report) => {
                    if generation_current(state, gen) {
                        mod_flag_continuation_set(
                            &viewer_hex,
                            author_hex,
                            &addr,
                            setup.list.version,
                            report.next_start.clone(),
                        );
                    }
                    // 予算超過で応答本文を読み捨てずに切断した場合は、フレーム境界へ
                    // 再同期できない。この回の後続取得で同じ接続を使わない。
                    if report.transport_broken {
                        conns.mark_failed(i);
                    }
                    for key in report.invalid_object_keys {
                        skip_keys.insert(key.clone());
                        bad_keys.push(key);
                    }
                    if !report.invalid_node_keys.is_empty() && generation_current(state, gen) {
                        if let Ok(mut bad) = state.mod_flag_node_bad_keys.lock() {
                            let mut total: usize =
                                bad.values().map(std::collections::HashSet::len).sum();
                            for key in report.invalid_node_keys {
                                if total >= MAX_NEGATIVE_MOD_FLAG_NODE_KEYS {
                                    break;
                                }
                                if bad.entry(addr.clone()).or_default().insert(key) {
                                    total += 1;
                                }
                            }
                        }
                    }
                    for (key, _version, bytes) in report.objects {
                        // 内容アドレスなので、検証済みの同じ鍵を別ノードから取り直す必要はない。
                        skip_keys.insert(key.clone());
                        // 2 ノード和集合では、鍵と内容ハッシュの合わない bytes を
                        // 先に入れてしまうと後続ノードの正しいオブジェクトを poison する。
                        // クライアント層でも弾くが、ここでも照合して不正な先入れを残さない。
                        if key.get(32..) == Some(&kamelio_crypto::hash::sha256(&bytes)[..]) {
                            objects.entry(key).or_insert(bytes);
                        }
                    }
                }
                Err(_) => conns.mark_failed(i),
            }
        }
        if objects.is_empty() {
            if !bad_keys.is_empty() && generation_current(state, gen) {
                if let Ok(mut bad) = state.mod_flag_bad_keys.lock() {
                    for key in bad_keys {
                        if bad.len() >= MAX_NEGATIVE_MOD_FLAG_KEYS {
                            break;
                        }
                        bad.insert(key);
                    }
                }
            }
            continue;
        }

        let mut flags = Vec::new();
        for (key, bytes) in objects {
            if flags.len() >= MAX_STORED_MOD_FLAGS_PER_ACCOUNT {
                break;
            }
            // 内容から一意に決まる不正だけを negative cache する。端末リストに
            // 端末が無い・まだ有効でない等の失敗は、端末リスト更新後に再検証する。
            let Ok(obj) = SignedObject::<ModFlag>::decode_envelope(&bytes) else {
                bad_keys.push(key);
                continue;
            };
            let device_id = match kamelio_client::moderation::verify_mod_flag_with_device_list(
                &obj,
                &setup.account,
                &setup.list,
                now,
            ) {
                Ok(device_id) => device_id,
                Err(error) => {
                    if mod_flag_verify_failure_is_permanent(error) {
                        bad_keys.push(key);
                    } else {
                        context_bad_keys.push((key, setup.list.version));
                    }
                    continue;
                }
            };
            let f = &obj.payload;
            let expected = kamelio_client::moderation::mod_flag_key(&setup.account, &bytes);
            if !matches!(
                f.target_kind,
                kamelio_core::objects::ModTargetKind::Account
                    | kamelio_core::objects::ModTargetKind::Post
            ) || expected.as_slice() != key.as_slice()
            {
                bad_keys.push(key);
                continue;
            }
            flags.push(StoredModFlag {
                key: hex_encode(&key),
                author_hex: hex_encode(&setup.account),
                device_hex: hex_encode(&device_id),
                target_kind: f.target_kind.as_str().to_string(),
                target_hex: hex_encode(&f.target),
                category: f.category,
                created_at: f.created_at,
            });
        }
        if !bad_keys.is_empty() && generation_current(state, gen) {
            if let Ok(mut bad) = state.mod_flag_bad_keys.lock() {
                // 負の記憶も有界にする。満杯でも同期予算自体は別にあるため、
                // ここでは新しい鍵を諦めるだけにする(既存の記憶を追い出さない)。
                for key in bad_keys {
                    if bad.len() >= MAX_NEGATIVE_MOD_FLAG_KEYS {
                        break;
                    }
                    bad.insert(key);
                }
            }
        }
        if !context_bad_keys.is_empty() && generation_current(state, gen) {
            if let Ok(mut bad) = state.mod_flag_context_bad_keys.lock() {
                // 同じ著者の古い端末リスト版の記憶はもう skip に使わないので先に掃除する。
                // 満杯のときは最も古い版を落とし、新しい失敗を必ず覚えられるようにする
                // (覚えられないと同じ不正フラグの検証を毎回やり直す)。
                bad.retain(|key, version| {
                    !(key.starts_with(&setup.account) && *version < setup.list.version)
                });
                for (key, version) in context_bad_keys {
                    if let Some(existing) = bad.get_mut(&key) {
                        *existing = version;
                        continue;
                    }
                    if bad.len() >= MAX_NEGATIVE_MOD_FLAG_CONTEXT_KEYS {
                        let oldest = bad
                            .iter()
                            .min_by_key(|(_, version)| **version)
                            .map(|(key, _)| key.clone());
                        if let Some(oldest) = oldest {
                            bad.remove(&oldest);
                        }
                    }
                    if bad.len() < MAX_NEGATIVE_MOD_FLAG_CONTEXT_KEYS {
                        bad.insert(key, version);
                    }
                }
            }
        }
        if !flags.is_empty() {
            if !generation_current(state, gen) {
                return out;
            }
            flags.sort_by_key(|f| (std::cmp::Reverse(f.created_at), f.key.clone()));
            flags.truncate(MAX_STORED_MOD_FLAGS_PER_ACCOUNT);
            out.insert(author_hex.clone(), flags);
        }
    }
    if generation_current(state, gen) {
        // 実際に処理できた台数ぶんだけ巡回位置を進める。予算切れで中断した
        // ウィンドウの残りは次同期の窓の先頭に来る。
        advance_mod_flag_node_rotation(completed_nodes);
    }
    out
}

/// ルート鍵(自己証明: key_id がアカウント ID に一致するものだけ)をバッチ取得する。
/// 既にキャッシュ済みの分はネットワークに出ない。返り値は要求した全アカウントのうち
/// 検証できたもの(キャッシュ済みを含む)。
pub(super) fn fetch_root_keys_batch(
    state: &AppState,
    conns: &mut NodeConns,
    accounts: &[AccountId],
) -> HashMap<AccountId, HybridVerifyingKey> {
    let mut out: HashMap<AccountId, HybridVerifyingKey> = HashMap::new();
    let mut missing: Vec<AccountId> = Vec::new();
    for account in accounts {
        let cached = state.root_vk_cache.lock().ok().and_then(|c| c.get(account).cloned());
        if let Some(vk) = cached {
            out.insert(*account, vk);
        } else if !missing.contains(account) {
            missing.push(*account);
        }
    }
    if missing.is_empty() {
        return out;
    }
    let keys: Vec<Vec<u8>> = missing.iter().map(|a| a.to_vec()).collect();
    let (roots, _inc) = conns.fetch_objects_verified(
        kamelio_net::protocol::objkind::ROOT_KEY,
        &keys,
        &|key, bytes| {
            let account = <[u8; 32]>::try_from(key).ok()?;
            match HybridVerifyingKey::from_bytes(bytes) {
                Ok(vk) if vk.key_id() == account => Some(vk),
                _ => None,
            }
        },
    );
    if let Ok(mut cache) = state.root_vk_cache.lock() {
        for (k, vk) in &roots {
            let Ok(acc) = <[u8; 32]>::try_from(k.as_slice()) else {
                continue;
            };
            if cache.len() >= ROOT_VK_CACHE_CAP && !cache.contains_key(&acc) {
                cache.clear();
            }
            cache.insert(acc, vk.clone());
        }
    }
    for (k, vk) in roots {
        if let Ok(acc) = <[u8; 32]>::try_from(k.as_slice()) {
            out.insert(acc, vk);
        }
    }
    out
}

/// フェーズ A: 端末リストの一括取得。
///
/// キャッシュに載っていない著者について、ルート鍵・端末リストをバッチ取得し、
/// 自己証明・署名・巻き戻しゲートの検査は従来と同じものをローカルで行う。
/// 返り値は 著者 hex → 準備(期限内で検証に通った端末リストのあるものだけ)。
fn prefetch_device_lists(
    state: &AppState,
    conns: &mut NodeConns,
    authors: &[String],
    now: u64,
    gen: u64,
) -> HashMap<String, AuthorSetup> {
    let mut out: HashMap<String, AuthorSetup> = HashMap::new();
    if !generation_current(state, gen) {
        return out;
    }
    let mut missing: Vec<(String, AccountId)> = Vec::new();
    for author_hex in authors {
        let Some(account) = hex_to_account(author_hex) else {
            continue;
        };
        if let Some((list, rv)) = device_list_cache_hit(state, &account) {
            if now < list.expires_at {
                insert_setup(&mut out, author_hex, account, list, rv);
            }
        } else {
            missing.push((author_hex.clone(), account));
        }
    }
    if missing.is_empty() {
        return out;
    }
    let accounts: Vec<AccountId> = missing.iter().map(|(_, a)| *a).collect();
    // ルート鍵は端末リストより長生きする自己証明キャッシュ。足りない分だけ取りに行く。
    let roots = fetch_root_keys_batch(state, conns, &accounts);
    let keys: Vec<Vec<u8>> = missing.iter().map(|(_, a)| a.to_vec()).collect();
    // 端末リスト(ルート鍵で署名検証)。
    let root_of = |key: &[u8]| -> Option<HybridVerifyingKey> {
        let acc = <[u8; 32]>::try_from(key).ok()?;
        if let Some(vk) = roots.get(&acc) {
            return Some(vk.clone());
        }
        state.root_vk_cache.lock().ok()?.get(&acc).cloned()
    };
    let (lists, _inc2) = conns.fetch_objects_verified_best(
        kamelio_net::protocol::objkind::DEVICE_LIST,
        &keys,
        &|key, bytes| {
            let account = <[u8; 32]>::try_from(key).ok()?;
            let root_vk = root_of(key)?;
            let signed: SignedObject<DeviceList> = SignedObject::decode_envelope(bytes).ok()?;
            signed.verify(&root_vk).ok()?;
            if signed.payload.account != account {
                return None;
            }
            let hash = kamelio_crypto::hash::sha256(bytes);
            Some((signed.payload, hash))
        },
        // ノードごとに版がずれるので、最初に見つかったリストではなく全ノードを
        // 当たって最も新しい版を採用する(古い版をゲートに記録して固定しない)。
        |new: &(DeviceList, [u8; 32]), old: &(DeviceList, [u8; 32])| {
            new.0.version > old.0.version
        },
    );
    for (author_hex, account) in &missing {
        if !generation_current(state, gen) {
            return out;
        }
        let key = account.to_vec();
        let Some((list, hash)) = lists.get(&key) else {
            continue;
        };
        // 巻き戻しゲートは開始時のアカウントのままであることを確かめてから通す。
        // (切り替え後の Client へ旧アカウントの端末リスト版を記録しない。)
        if with_same_client(state, gen, |c| {
            c.accept_device_list_gate(account, list.version, *hash)
                .map_err(|_| "gate".to_string())
        })
        .is_err()
        {
            continue;
        }
        if !generation_current(state, gen) {
            return out;
        }
        let Some(root_vk) = roots.get(account).cloned().or_else(|| root_of(&key)) else {
            continue;
        };
        // 期限切れの端末リストの端末の新しい投稿は受け付けない(FeedVerifier と同じ方針。
        // キャッシュ経由と同じく、取り直した場合もここで落とす)。
        if now >= list.expires_at {
            continue;
        }
        // キャッシュに入れる(従来の取得経路と同じ条件で)。
        if !cfg!(test) {
            if let Ok(mut cache) = state.device_list_cache.lock() {
                if cache.len() >= DEVICE_LIST_CACHE_CAP && !cache.contains_key(account) {
                    let t = now;
                    cache.retain(|_, (at, _)| t.saturating_sub(*at) < DEVICE_LIST_CACHE_TTL_SECS);
                    if cache.len() >= DEVICE_LIST_CACHE_CAP {
                        cache.clear();
                    }
                }
                cache.insert(*account, (now, list.clone()));
            }
        }
        clear_missing_device_list(state, account);
        insert_setup(&mut out, author_hex, *account, list.clone(), root_vk);
    }
    out
}

/// 端末リストのバッチ取得(タイムライン以外の「みんなの投稿」などから使う)。
/// 検証・キャッシュ・巻き戻しゲートは `prefetch_device_lists` と同じ。
pub(super) fn prefetch_device_lists_batch(
    state: &AppState,
    conns: &mut NodeConns,
    authors: &[String],
    now: u64,
    gen: u64,
) -> HashMap<String, DeviceList> {
    prefetch_device_lists(state, conns, authors, now, gen)
        .into_iter()
        .map(|(author, setup)| (author, setup.list))
        .collect()
}

fn insert_setup(
    out: &mut HashMap<String, AuthorSetup>,
    author_hex: &str,
    account: AccountId,
    list: DeviceList,
    rv: HybridVerifyingKey,
) {
    let mut post_devices: Vec<([u8; 16], HybridVerifyingKey, Option<u64>)> = list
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
        if r.max_sequence_exclusive == 0
            || post_devices.iter().any(|(id, _, _)| *id == r.device_id)
        {
            continue;
        }
        if let Ok(vk) = HybridVerifyingKey::from_bytes(&r.verify_key) {
            post_devices.push((r.device_id, vk, Some(r.max_sequence_exclusive)));
        }
    }
    let _ = rv;
    out.insert(
        author_hex.to_string(),
        AuthorSetup {
            account,
            list,
            post_devices,
        },
    );
}

/// フェーズ A 補助: プロフィールの一括取得(表示名・アバター用)。
/// 返り値は 著者 hex → (表示名, 自己紹介, アバター参照)。
fn prefetch_profiles(
    state: &AppState,
    conns: &mut NodeConns,
    authors: &[String],
    self_hex: &str,
    setups: &HashMap<String, AuthorSetup>,
) -> HashMap<String, (String, String, String, u64)> {
    use kamelio_core::objects::Profile;
    let targets: Vec<(String, AccountId)> = authors
        .iter()
        .filter(|a| *a != self_hex && setups.contains_key(*a))
        .filter_map(|a| hex_to_account(a).map(|acc| (a.clone(), acc)))
        .collect();
    if targets.is_empty() {
        return HashMap::new();
    }
    let keys: Vec<Vec<u8>> = targets.iter().map(|(_, a)| a.to_vec()).collect();
    let root_of = |key: &[u8]| -> Option<HybridVerifyingKey> {
        let acc = <[u8; 32]>::try_from(key).ok()?;
        // フェーズ A で検証・キャッシュ済みのはず。無ければ検証できないので落とす。
        state.root_vk_cache.lock().ok()?.get(&acc).cloned()
    };
    // ノードごとに版がずれるので、古いプロフィールを先に返すノードがあっても
    // 全ノードのうち最も新しい版を採用する(連絡先の表示名・アバターを
    // 古い版で巻き戻さない)。
    let (profiles, _inc) = conns.fetch_objects_verified_best(
        kamelio_net::protocol::objkind::PROFILE,
        &keys,
        &|key, bytes| {
            let account = <[u8; 32]>::try_from(key).ok()?;
            let root_vk = root_of(key)?;
            let signed: SignedObject<Profile> = SignedObject::decode_envelope(bytes).ok()?;
            signed.verify(&root_vk).ok()?;
            if signed.payload.account != account {
                return None;
            }
            Some(signed.payload)
        },
        |new: &Profile, old: &Profile| new.version > old.version,
    );
    let mut out = HashMap::new();
    for (author_hex, account) in targets {
        let Some(p) = profiles.get(account.as_slice()) else {
            continue;
        };
        out.insert(
            author_hex,
            (
                p.display_name.chars().take(MAX_PROFILE_CHARS).collect(),
                p.bio.chars().take(MAX_PROFILE_CHARS).collect(),
                p.avatar_ref
                    .clone()
                    .filter(|r| media::is_image_ref(r))
                    .unwrap_or_default(),
                p.version,
            ),
        );
    }
    out
}

/// フェーズ B: キー一覧の一括取得。
/// 返り値は (著者hex, 端末hex) → 連番の昇順一覧(重複なし)。応答した最大 2 ノードの
/// 和集合(従来の単発列挙と同じ冗長性)。バッチを知らないノードは従来の単発列挙に
/// 落とす。どのノードからも応答が無かった端末は結果に載らない(従来の None と同じ)。
fn prefetch_listings(
    conns: &mut NodeConns,
    devs: &[DevQuery],
) -> HashMap<(String, String), Vec<u64>> {
    use kamelio_net::protocol::{MAX_MULTI_PER_PREFIX, MAX_MULTI_PREFIXES};
    // 端末ごとの和集合(キーの重複はここで潰れる)。
    let mut merged: HashMap<(String, String), BTreeSet<u64>> = HashMap::new();
    let mut answered = 0usize;
    for i in 0..conns.addrs.len() {
        if answered >= 2 {
            break;
        }
        // 既に clearnet ノードから応答を得ているときは、2 軒目のために
        // 廃止済みの .onion 接続を待たない。
        if answered >= 1 && is_onion_node_addr(&conns.addrs[i]) {
            break;
        }
        let mut node_answered = false;
        let mut use_legacy = conns.legacy[i];
        if !use_legacy {
            // バッチ版: ページングの状態機械。各端末は (次の開始キー, 済みページ数) を
            // 持ち、ちょうど上限件数返ったものだけ開始キーを進めて取り直す。
            // ページをめくる往復は、めくる必要のある全端末ぶんが 1 つのマルチ列挙に
            // 束ねられる(深いページングは端末の数だけ掛からない)。
            let mut pending: Vec<(usize, Vec<u8>, usize)> = devs
                .iter()
                .enumerate()
                .map(|(idx, dq)| (idx, dq.start.clone(), 0usize))
                .collect();
            let mut restart_legacy = false;
            let mut conn_dead = false;
            while !pending.is_empty() && !restart_legacy && !conn_dead {
                let batch: Vec<(usize, Vec<u8>, usize)> =
                    pending.iter().take(MAX_MULTI_PREFIXES).cloned().collect();
                let items: Vec<(Vec<u8>, Option<Vec<u8>>)> = batch
                    .iter()
                    .map(|(idx, start, _)| (devs[*idx].prefix.clone(), Some(start.clone())))
                    .collect();
                let Some(c) = conns.get(i) else {
                    conn_dead = true;
                    break;
                };
                let results =
                    match c.list_objects_multi(kamelio_net::protocol::objkind::POST, &items) {
                        Ok(r) => r,
                        Err(kamelio_net::client::NetError::NodeError(_)) => {
                            // マルチ列挙を知らない古いノード。従来の単発列挙に切り替える
                            // (集めた分はマージ済みで、重複は集合が潰す)。
                            restart_legacy = true;
                            break;
                        }
                        Err(e) => {
                            conns.mark_error(i, Some(&e));
                            conn_dead = true;
                            break;
                        }
                    };
                node_answered = true;
                if results.len() != batch.len() {
                    // 形の合わない応答は信用しない。
                    break;
                }
                // このバッチに入らなかった分は残しておく。
                let mut next: Vec<(usize, Vec<u8>, usize)> =
                    pending.iter().skip(batch.len()).cloned().collect();
                for ((idx, start, pages), keys) in batch.iter().zip(results.iter()) {
                    let dq = &devs[*idx];
                    let entry = merged
                        .entry((dq.author_hex.clone(), dq.device_hex.clone()))
                        .or_default();
                    let mut last_raw: Option<Vec<u8>> = None;
                    for (k, _ver) in keys {
                        if k.len() == 56 && k.starts_with(&dq.prefix) {
                            let mut seq = [0u8; 8];
                            seq.copy_from_slice(&k[48..]);
                            entry.insert(u64::from_be_bytes(seq));
                        }
                        if last_raw.as_ref().is_none_or(|l: &Vec<u8>| k > l) {
                            last_raw = Some(k.clone());
                        }
                    }
                    // ちょうど上限件数返ったものは続きがあるかもしれない
                    // (ページの上限までは開始キーを進めて取り直す)。
                    // start は inclusive なので、次のページは最後のキーの直後(末尾に 0x00)から。
                    // マルチ列挙は 1 ページ 64 件なので、単発列挙(512 件)と同じキー数を
                    // 覆うようページ上限を換算する。
                    let max_pages = dq
                        .max_pages
                        .saturating_mul(LIST_PAGE / MAX_MULTI_PER_PREFIX);
                    if keys.len() >= MAX_MULTI_PER_PREFIX && pages + 1 < max_pages {
                        if let Some(mut last) = last_raw {
                            // start を無視するノードが同じページを返し続ける場合は止める
                            // (開始キーが前進していないなら次ページは無いものとして扱う)。
                            if last.as_slice() >= start.as_slice() {
                                last.push(0);
                                next.push((*idx, last, pages + 1));
                            }
                        }
                    }
                }
                pending = next;
            }
            if restart_legacy {
                use_legacy = true;
            }
            if conn_dead {
                continue;
            }
        }
        if use_legacy {
            // 従来版(バッチ非対応ノード): 端末ごとに単発で列挙する(従来の list_seqs
            // と同じ経路。結果は同じ集合にマージする)。
            conns.legacy[i] = true;
            for dq in devs {
                let mut start_key = dq.start.clone();
                for _ in 0..dq.max_pages {
                    let Some(c) = conns.get(i) else { break };
                    let keys = match c.list_objects_from(
                        kamelio_net::protocol::objkind::POST,
                        &dq.prefix,
                        Some(&start_key),
                    ) {
                        Ok(k) => k,
                        Err(kamelio_net::client::NetError::NodeError(_)) => break,
                        Err(e) => {
                            conns.mark_error(i, Some(&e));
                            break;
                        }
                    };
                    node_answered = true;
                    let full = keys.len() >= LIST_PAGE;
                    let Some(last_raw) = keys.iter().map(|(k, _)| k).max().cloned() else {
                        break;
                    };
                    let entry = merged
                        .entry((dq.author_hex.clone(), dq.device_hex.clone()))
                        .or_default();
                    for (k, _) in &keys {
                        if k.len() == 56 && k.starts_with(&dq.prefix) {
                            let mut seq = [0u8; 8];
                            seq.copy_from_slice(&k[48..]);
                            entry.insert(u64::from_be_bytes(seq));
                        }
                    }
                    if !full {
                        break;
                    }
                    // 古いノードが start を無視して同じページを返し続けても前進しない。
                    if last_raw < start_key {
                        break;
                    }
                    start_key = last_raw;
                    start_key.push(0);
                }
            }
        }
        if node_answered {
            answered += 1;
        }
    }
    merged
        .into_iter()
        .map(|(k, set)| (k, set.into_iter().collect()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_list_context_mod_flag_failure_is_not_negative_cached() {
        use kamelio_client::moderation::ModFlagVerifyError;
        assert!(!mod_flag_verify_failure_is_permanent(
            ModFlagVerifyError::DeviceListContext
        ));
        assert!(mod_flag_verify_failure_is_permanent(
            ModFlagVerifyError::InvalidObject
        ));
    }

    fn start_mod_flag_node() -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        drop(l);
        let a = addr.clone();
        std::thread::spawn(move || {
            let server =
                kamelio_net::server::NodeServer::new(kamelio_delivery::MailboxNode::new());
            let _ = server.serve(&a);
        });
        for _ in 0..200 {
            if kamelio_net::NodeClient::connect(&addr).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        addr
    }

    fn put_mod_flag(node: &str, account: &[u8; 32], payload: &[u8]) {
        let mut key = account.to_vec();
        key.extend_from_slice(&kamelio_crypto::hash::sha256(payload));
        let mut conn = kamelio_net::NodeClient::connect(node).unwrap();
        conn.put_object(
            kamelio_net::protocol::objkind::MOD_FLAG,
            &key,
            1,
            payload,
            now() + 3600,
        )
        .unwrap();
    }

    fn test_setup(account: [u8; 32], version: u64) -> AuthorSetup {
        AuthorSetup {
            account,
            list: DeviceList {
                account,
                version,
                created_at: 1,
                expires_at: u64::MAX,
                next_root_commitment: [0u8; 32],
                devices: Vec::new(),
                retired_devices: Vec::new(),
            },
            post_devices: Vec::new(),
        }
    }

    fn test_state() -> AppState {
        AppState::new(
            std::path::PathBuf::from("."),
            std::path::PathBuf::from("."),
            None,
        )
    }

    /// 3 台目にだけ置かれたフラグは、空応答のノードを飛ばして見つける。
    #[test]
    fn batch_mod_flag_discovers_flag_on_third_node() {
        let n1 = start_mod_flag_node();
        let n2 = start_mod_flag_node();
        let n3 = start_mod_flag_node();
        let account = [0x31u8; 32];
        let author_hex = hex_encode(&account);
        put_mod_flag(&n3, &account, b"flag-on-third-node");
        let state = test_state();
        let addrs = vec![n1.clone(), n2.clone(), n3.clone()];
        let route = NetRoute { tor: false };
        let mut conns = NodeConns::new(&state, &addrs, route);
        let authors = vec![author_hex.clone()];
        let mut setups = HashMap::new();
        setups.insert(author_hex.clone(), test_setup(account, 7));
        let skips = HashMap::new();
        let nodes = mod_flag_node_window(addrs.len(), 0);
        let need = batch_mod_flag_authors(&state, &mut conns, &authors, &setups, &skips, &nodes)
            .expect("batch path");
        assert!(need.contains(&author_hex), "3 台目のフラグを取りこぼさない");
    }

    /// 巡回窓は 4 台以下なら全台、超えるなら最大 4 台。窓は台数ぶん進むので、
    /// 最悪の開始位置からでも ceil(N/4) 同期以内に全ノードを網羅する。
    #[test]
    fn mod_flag_node_window_bounded_and_covers_all_nodes() {
        for len in 1..=MAX_MOD_FLAG_NODES_PER_SYNC {
            assert_eq!(mod_flag_node_window(len, 0), (0..len).collect::<Vec<_>>());
            assert_eq!(mod_flag_node_window(len, 99), (0..len).collect::<Vec<_>>());
        }
        for len in 1usize..=16 {
            let expected_syncs = len.div_ceil(MAX_MOD_FLAG_NODES_PER_SYNC);
            for start in 0..len {
                let mut seen: HashSet<usize> = HashSet::new();
                for step in 0..expected_syncs {
                    let window =
                        mod_flag_node_window(len, start + step * MAX_MOD_FLAG_NODES_PER_SYNC);
                    assert_eq!(window.len(), len.min(MAX_MOD_FLAG_NODES_PER_SYNC));
                    let unique: HashSet<usize> = window.iter().copied().collect();
                    assert_eq!(unique.len(), window.len(), "同一同期の窓に重複がない");
                    assert!(window.iter().all(|&i| i < len));
                    seen.extend(window);
                }
                assert_eq!(
                    seen.len(),
                    len,
                    "len={len} start={start}: {expected_syncs} 同期以内に全ノードを網羅する"
                );
            }
        }
    }

    /// ノードが 4 台を超えても、窓の外のノードに置かれたフラグは次の巡回で見つける。
    /// 巡回は窓の台数ぶん進むので、5 台なら 2 同期以内に 5 台目へ届く。
    /// 負のキャッシュを持たないので、同じ端末リスト版でも次の同期で必ず再確認する。
    #[test]
    fn batch_mod_flag_rotates_window_and_discovers_later_node() {
        let nodes_addr: Vec<String> = (0..5).map(|_| start_mod_flag_node()).collect();
        let account = [0x42u8; 32];
        let author_hex = hex_encode(&account);
        put_mod_flag(&nodes_addr[4], &account, b"flag-on-fifth-node");
        let state = test_state();
        let route = NetRoute { tor: false };
        let authors = vec![author_hex.clone()];
        let mut setups = HashMap::new();
        setups.insert(author_hex.clone(), test_setup(account, 9));
        let skips = HashMap::new();
        let expected_syncs = nodes_addr.len().div_ceil(MAX_MOD_FLAG_NODES_PER_SYNC);
        let mut found_at = None;
        for step in 0..expected_syncs {
            let nodes = mod_flag_node_window(
                nodes_addr.len(),
                step * MAX_MOD_FLAG_NODES_PER_SYNC,
            );
            assert!(nodes.len() <= MAX_MOD_FLAG_NODES_PER_SYNC);
            let mut conns = NodeConns::new(&state, &nodes_addr, route);
            let need =
                batch_mod_flag_authors(&state, &mut conns, &authors, &setups, &skips, &nodes)
                    .expect("batch path");
            if step == 0 {
                assert!(
                    !need.contains(&author_hex),
                    "窓の外のノードはこの同期では問い合わせない"
                );
            }
            if need.contains(&author_hex) {
                found_at = Some(step);
                break;
            }
        }
        assert!(
            found_at.is_some_and(|s| s < expected_syncs),
            "窓の台数ぶん進む巡回で 5 台目のフラグを {expected_syncs} 同期以内に見つける"
        );
    }

    /// 同じ窓の複数ノードに別著者のフラグが分かれていても、全ノードを問い合わせて
    /// 全著者の新着を返す(新しい鍵を 2 台見つけた時点で打ち切らない)。
    #[test]
    fn batch_mod_flag_queries_all_nodes_in_window_for_all_authors() {
        let nodes_addr: Vec<String> = (0..4).map(|_| start_mod_flag_node()).collect();
        let accounts = [[0x51u8; 32], [0x52u8; 32], [0x53u8; 32]];
        let author_hexes: Vec<String> = accounts.iter().map(|a| hex_encode(a)).collect();
        // 3 台目にだけ置かれた 3 人目のフラグを取りこぼさない。
        put_mod_flag(&nodes_addr[0], &accounts[0], b"flag-a-on-first");
        put_mod_flag(&nodes_addr[1], &accounts[1], b"flag-b-on-second");
        put_mod_flag(&nodes_addr[3], &accounts[2], b"flag-c-on-fourth");
        let state = test_state();
        let route = NetRoute { tor: false };
        let mut setups = HashMap::new();
        for (account, hex) in accounts.iter().zip(&author_hexes) {
            setups.insert(hex.clone(), test_setup(*account, 11));
        }
        let skips = HashMap::new();
        let nodes = mod_flag_node_window(nodes_addr.len(), 0);
        assert_eq!(nodes.len(), nodes_addr.len(), "4 台以下は全台が窓");
        let mut conns = NodeConns::new(&state, &nodes_addr, route);
        let need =
            batch_mod_flag_authors(&state, &mut conns, &author_hexes, &setups, &skips, &nodes)
                .expect("batch path");
        for hex in &author_hexes {
            assert!(need.contains(hex), "同じ窓の後ろのノードのフラグも返す: {hex}");
        }
    }

    /// 著者ごとの取得も窓の全ノードを当たる(フラグを返す 2 ノードで打ち切らない)。
    /// 先頭 2 ノードの不正フラグで打ち切ると、4 台目の不正鍵を検出できない。
    #[test]
    fn prefetch_mod_flags_queries_all_nodes_in_window() {
        let nodes_addr: Vec<String> = (0..4).map(|_| start_mod_flag_node()).collect();
        let account = [0x61u8; 32];
        let author_hex = hex_encode(&account);
        let payloads: [&[u8]; 3] = [b"bad-one", b"bad-two", b"bad-three"];
        put_mod_flag(&nodes_addr[0], &account, payloads[0]);
        put_mod_flag(&nodes_addr[1], &account, payloads[1]);
        put_mod_flag(&nodes_addr[3], &account, payloads[2]);
        let state = test_state();
        let route = NetRoute { tor: false };
        let authors = vec![author_hex.clone()];
        let mut setups = HashMap::new();
        setups.insert(author_hex, test_setup(account, 13));
        let mut conns = NodeConns::new(&state, &nodes_addr, route);
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let _ = prefetch_mod_flags(&state, &mut conns, &authors, &setups, now(), gen);
        let bad = state.mod_flag_bad_keys.lock().unwrap();
        for payload in payloads {
            let mut key = account.to_vec();
            key.extend_from_slice(&kamelio_crypto::hash::sha256(payload));
            assert!(bad.contains(&key), "4 台目の不正フラグも確認する");
        }
    }

    /// 予算切れで窓の途中までしか処理できなかったとき、巡回位置は処理できた
    /// 台数ぶんだけ進み、次同期は未処理のノードから再開する。どんなノード数・
    /// 予算でも有界の同期数で全ノードに到達し、飢餓が起きない。
    #[test]
    fn interrupted_mod_flag_window_resumes_without_starving_nodes() {
        for len in 1usize..=16 {
            for budget in 1usize..=MAX_MOD_FLAG_NODES_PER_SYNC {
                let mut rotation = 0usize;
                let mut seen: HashSet<usize> = HashSet::new();
                for _ in 0..(len * 2 + 8) {
                    let window = mod_flag_node_order(len, rotation);
                    assert_eq!(window.len(), len.min(MAX_MOD_FLAG_NODES_PER_SYNC));
                    assert_eq!(
                        window.iter().copied().collect::<HashSet<_>>().len(),
                        window.len()
                    );
                    let completed = window.len().min(budget);
                    seen.extend(window.iter().take(completed).copied());
                    rotation = next_mod_flag_node_rotation(rotation, completed);
                    if seen.len() == len {
                        break;
                    }
                }
                assert_eq!(
                    seen.len(),
                    len,
                    "len={len} budget={budget}: all nodes must be reached"
                );
            }
        }
        // 8 台で 1 台しか進めないとき、旧来の +4 固定では窓 [0..3] の後が
        // [4..7] に飛んで 1..3 が飢餓になる。完了台数ぶんの +1 なら 1 から再開する。
        let rotation = next_mod_flag_node_rotation(0, 1);
        assert_eq!(mod_flag_node_order(8, rotation)[0], 1);
    }

    #[test]
    fn mod_flag_continuation_cursor_is_scoped_and_resets_on_list_version_change() {
        let viewer = "test-viewer-modflag-cursor";
        let author = "test-author-modflag-cursor";
        let node = "test-node-modflag-cursor";
        mod_flag_continuation_set(viewer, author, node, 7, Some(vec![1; 64]));
        assert_eq!(
            mod_flag_continuation_get(viewer, author, node, 7),
            Some(vec![1; 64])
        );
        // 端末リスト版が変わったら破棄して先頭からやり直す。
        assert_eq!(mod_flag_continuation_get(viewer, author, node, 8), None);
        assert_eq!(mod_flag_continuation_get(viewer, author, node, 7), None);
        mod_flag_continuation_set(viewer, author, node, 8, Some(vec![2; 65]));
        assert_eq!(
            mod_flag_continuation_get(viewer, author, node, 8),
            Some(vec![2; 65])
        );
        mod_flag_continuation_set(viewer, author, node, 8, None);
        assert_eq!(mod_flag_continuation_get(viewer, author, node, 8), None);
    }
}
