// 添付(画像・動画)の保管と取得(§21)。
//
// 画像は添付ごとの乱数鍵でチャンク暗号化し(kamelio-core::attachment)、暗号文を
// 断片に分けてノードに置く。断片のキーは内容の SHA-256(内容アドレス)なので、
// ノードや第三者が差し替えても取得側のハッシュ照合で見抜ける。断片の並び
// (目録)も同じく内容アドレスで置き、参照文字列には目録のハッシュと復号鍵を載せる。
//
// 参照の形式: `km1|<mime>|<平文長>|<チャンク数>|<目録 SHA-256>|<鍵>|<平文 SHA-256>`
// 参照は復号鍵を含むので、DM では E2EE メッセージの中だけで渡す。公開投稿・
// プロフィールでは参照ごと公開する(誰でも見られる画像になる — 投稿と同じ扱い)。

use super::*;
use kamelio_core::attachment::{decrypt_attachment, encrypt_attachment, AttachmentManifest};

/// 1 断片の上限。ノードの 1 オブジェクト上限(256 KiB)より小さくする。
const PIECE_LEN: usize = 200 * 1024;
/// 添付 1 件の平文の上限(動画を含む。画像はフロントで縮めてから渡す)。
/// 以前の版は 5 MiB で、それを超える参照は古いアプリでは表示されない。
pub(crate) const MAX_MEDIA_BYTES: usize = 12 * 1024 * 1024;
/// 断片数の上限(暗号文はチャンクごとに 20 バイト程度増える)。
const MAX_PIECES: usize = MAX_MEDIA_BYTES / PIECE_LEN + 4;
/// アップロード先のノード数の上限。
const MAX_UPLOAD_NODES: usize = 4;
/// 断片の保管期限(投稿と同じ OBJECT_TTL_SECS = 約 90 日)。
const MEDIA_TTL_SECS: u64 = OBJECT_TTL_SECS;
/// 復号済み画像の手元キャッシュの上限(バイト、data URL の文字数)。
const MAX_CACHE_BYTES: usize = 48 * 1024 * 1024;

/// MP4 として受け付ける主ブランド(ftyp の直後の 4 バイト)。
const MP4_BRANDS: &[&[u8]] = &[
    b"isom", b"iso2", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"avc1", b"dash", b"M4V ",
];

/// 受け付ける画像・動画の種類。中身の先頭バイトで判定し、利用者・相手の申告は信用しない
/// (SVG などスクリプトを含みうる形式は扱わない)。動画は MP4(ftyp)と WebM だけ。
pub(crate) fn sniff_mime(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        Some("image/png")
    } else if b.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some("image/webp")
    } else if b.len() >= 12 && &b[4..8] == b"ftyp" && MP4_BRANDS.contains(&&b[8..12]) {
        // ISO-BMFF は AVIF・HEIC・QuickTime なども同じ形なので、MP4 の主ブランドだけを受け付ける
        // (それ以外を動画として出すと、再生できない動画プレイヤーになる)。
        Some("video/mp4")
    } else if b.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) {
        Some("video/webm")
    } else {
        None
    }
}

/// 解釈済みの添付参照。
pub(crate) struct MediaRef {
    pub mime: &'static str,
    pub len: u64,
    pub chunks: u32,
    pub index: [u8; 32],
    pub key: zeroize::Zeroizing<[u8; 32]>,
    pub hash: [u8; 32],
}

/// 参照の平文長とチャンク数から、暗号文全体(ヘッダー 12 + 平文長 + チャンクごと 20)の
/// 長さを計算する。オーバーフローは None。
fn expected_cipher_len(m: &MediaRef) -> Option<usize> {
    let len = usize::try_from(m.len).ok()?;
    let overhead = (m.chunks as usize).checked_mul(20)?;
    12usize.checked_add(len)?.checked_add(overhead)
}

/// 参照を解釈する(相手由来の文字列なので、形式・上限をすべて検査する)。
pub(crate) fn parse_ref(s: &str) -> Option<MediaRef> {
    if s.len() > 400 {
        return None;
    }
    let mut it = s.split('|');
    if it.next()? != "km1" {
        return None;
    }
    let mime = match it.next()? {
        "image/png" => "image/png",
        "image/jpeg" => "image/jpeg",
        "image/gif" => "image/gif",
        "image/webp" => "image/webp",
        "video/mp4" => "video/mp4",
        "video/webm" => "video/webm",
        _ => return None,
    };
    let len: u64 = it.next()?.parse().ok()?;
    let chunks: u32 = it.next()?.parse().ok()?;
    let index = hex_to_32(it.next()?)?;
    let key = zeroize::Zeroizing::new(hex_to_32(it.next()?)?);
    let hash = hex_to_32(it.next()?)?;
    if it.next().is_some() || len == 0 || len > MAX_MEDIA_BYTES as u64 {
        return None;
    }
    let expected = (len as usize)
        .div_ceil(kamelio_core::attachment::CHUNK_SIZE)
        .max(1);
    if chunks as usize != expected {
        return None;
    }
    Some(MediaRef {
        mime,
        len,
        chunks,
        index,
        key,
        hash,
    })
}

/// 画像の添付参照か(アバター・ヘッダーは画像だけ。動画を置かれると表示で <img> が壊れる)。
pub(crate) fn is_image_ref(s: &str) -> bool {
    parse_ref(s).is_some_and(|m| m.mime.starts_with("image/"))
}

// --- base64(標準アルファベット。依存を増やさないため自前で持つ) ---

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub(crate) fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    let trimmed: &[u8] = {
        let mut end = bytes.len();
        while end > 0 && bytes[end - 1] == b'=' {
            end -= 1;
        }
        &bytes[..end]
    };
    if trimmed.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    for chunk in trimmed.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// 画像を暗号化してノードに置き、参照を返す。`data` は base64(データ URL の
/// 接頭辞つきでもよい)。種類は中身から判定する。
#[tauri::command(async)]
pub fn upload_media(data: String, state: tauri::State<AppState>) -> Result<String, String> {
    upload_media_core(&state, data)
}

pub(crate) fn upload_media_core(state: &AppState, data: String) -> Result<String, String> {
    // 暗号化と複製には時間がかかりうる。開始時の世代と通信経路を覚え、最初の put の
    // 直前に照合する(切り替え後のプロセスから旧アカウントの画像を出さない)。
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let route = NetRoute::capture(state)?;
    let raw = data.split_once(',').map(|(_, b)| b).unwrap_or(&data);
    if raw.len() > MAX_MEDIA_BYTES / 3 * 4 + 16 {
        return Err("media too large".into());
    }
    let plain = zeroize::Zeroizing::new(b64_decode(raw).ok_or("bad media data")?);
    if plain.is_empty() || plain.len() > MAX_MEDIA_BYTES {
        return Err("media too large".into());
    }
    let mime = sniff_mime(&plain).ok_or("unsupported media")?;
    let (blob, manifest) = encrypt_attachment(&plain).map_err(|_| "encrypt failed".to_string())?;
    let pieces: Vec<&[u8]> = blob.chunks(PIECE_LEN).collect();
    if pieces.len() > MAX_PIECES {
        return Err("media too large".into());
    }
    let mut index = Vec::with_capacity(pieces.len() * 32);
    let mut objects: Vec<([u8; 32], &[u8])> = Vec::with_capacity(pieces.len() + 1);
    for p in &pieces {
        let h = kamelio_crypto::hash::sha256(p);
        index.extend_from_slice(&h);
        objects.push((h, p));
    }
    let index_hash = kamelio_crypto::hash::sha256(&index);
    objects.push((index_hash, &index));

    let own = own_node_addrs(state);
    let (revoked, nodes) = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| (d.device_revoked, effective_nodes(&d, &own)))?;
    if revoked {
        return Err("device revoked".into());
    }
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let stored = put_objects(state, &nodes, &objects, gen, route)?;
    if stored == 0 {
        return Err("どのノードにも画像をアップロードできませんでした".into());
    }
    Ok(format!(
        "km1|{mime}|{}|{}|{}|{}|{}",
        manifest.plaintext_len,
        manifest.chunk_count,
        hex_encode(&index_hash),
        hex_encode(&manifest.key[..]),
        hex_encode(&manifest.plaintext_hash),
    ))
}

/// 断片をノードに置く。全断片を置けたノードの数を返す。
/// 世代は最初の投入が成功する直前まで照合する。一度投入できたらコミット境界を
/// 越えているので、残りの断片・複製は中断しない(中途半端な欠損を増やさない)。
fn put_objects(
    state: &AppState,
    nodes: &[String],
    objects: &[([u8; 32], &[u8])],
    expect_gen: u64,
    route: NetRoute,
) -> Result<usize, String> {
    let now = now();
    let mut ok_nodes = 0usize;
    let mut committed = false;
    for addr in nodes.iter().take(MAX_UPLOAD_NODES) {
        let Ok(mut conn) = connect_node(state, addr, route) else {
            continue;
        };
        // 版は時刻にする: 内容アドレス検査に未対応の古いノードでも、同じ内容の
        // 再公開(期限の延長)を新しい版として受け付けてもらえる。
        let mut all = true;
        for (h, b) in objects {
            if !committed {
                ensure_generation_current(state, expect_gen)?;
            }
            if conn
                .put_object(
                    kamelio_net::protocol::objkind::ATTACHMENT,
                    h,
                    now,
                    b,
                    now + MEDIA_TTL_SECS,
                )
                .is_err()
            {
                all = false;
                break;
            }
            committed = true;
        }
        if all {
            ok_nodes += 1;
        }
    }
    Ok(ok_nodes)
}

/// 取得の結果。Missing は「応答したノードには無い」、Failed は「どのノードにも
/// 問い合わせられなかった(通信の失敗)」。自分の添付の延長では、恒久的に無い
/// 参照を飛ばし、一時的な失敗だけ再試行対象にするために区別する。
enum FetchOutcome<T> {
    Found(T),
    Missing,
    Failed,
}

/// 内容アドレスのオブジェクトを、ハッシュが合うものが見つかるまでノードを順に当たって得る。
fn get_verified(
    conns: &mut [(String, Option<BoxedNodeClient>)],
    state: &AppState,
    hash: &[u8; 32],
    route: NetRoute,
) -> FetchOutcome<Vec<u8>> {
    let mut any_answered = false;
    let mut any_failed = false;
    for (addr, conn) in conns.iter_mut() {
        if conn.is_none() {
            *conn = connect_node(state, addr, route).ok();
        }
        let Some(c) = conn.as_mut() else {
            any_failed = true;
            continue;
        };
        match c.get_object(kamelio_net::protocol::objkind::ATTACHMENT, hash) {
            Ok(Some((_v, b))) if kamelio_crypto::hash::sha256(&b) == *hash => {
                return FetchOutcome::Found(b)
            }
            // 内容が壊れている(ハッシュ不一致)ノードは「無い」の根拠にしない。
            // 別ノードには正しい内容があるかもしれないので不確定として扱う。
            Ok(Some(_)) => any_failed = true,
            // はっきり Ok(None) を返したノードだけを「無い」の根拠にする。
            Ok(None) => any_answered = true,
            // ノードエラーは一時的な拒否・障害と区別できないので同様に不確定。
            Err(kamelio_net::client::NetError::NodeError(_)) => any_failed = true,
            Err(_) => {
                *conn = None;
                any_failed = true;
            }
        }
    }
    // ノードの一部に問い合わせられなかった・エラーや内容不一致があったなら
    // 「無い」と確定しない(自分の添付の延長対象を恒久的に外さない)。
    if any_answered && !any_failed {
        FetchOutcome::Missing
    } else {
        FetchOutcome::Failed
    }
}

/// バッチ 1 回に載せる断片数。ノードの応答バジェット(1.5 MiB)を断片サイズ
/// (200 KiB)で割って 1 を引いた量 — この件数なら 1 応答に必ず収まる。
const PIECES_PER_BATCH: usize = 6;

/// 内容アドレスの断片群を一括取得する。戻り値はハッシュと同じ順。
///
/// ノードごとに: バッチ取得(`get_objects`)を試し、バッチ非対応の古いノード
/// (エラー応答)では従来の 1 件ずつの取得に落とす。バジェットで省略された・
/// そのノードに無い断片は、次のノードで埋める。すべての断片がハッシュ照合つきで
/// 集まらなければ None。
fn get_pieces_verified(
    conns: &mut [(String, Option<BoxedNodeClient>)],
    state: &AppState,
    hashes: &[[u8; 32]],
    route: NetRoute,
) -> FetchOutcome<Vec<Vec<u8>>> {
    let mut pieces: Vec<Option<Vec<u8>>> = hashes.iter().map(|_| None).collect();
    // バッチ非対応と分かったノードの番号(この取得の間だけ覚える)。
    let mut legacy: Vec<bool> = conns.iter().map(|_| false).collect();
    let mut any_answered = false;
    let mut any_failed = false;
    for (done, chunk) in hashes.chunks(PIECES_PER_BATCH).enumerate() {
        let start = done * PIECES_PER_BATCH;
        for (i, (addr, conn)) in conns.iter_mut().enumerate() {
            // このチャンクでまだ取れていない番号。
            let want: Vec<usize> = (0..chunk.len())
                .filter(|j| pieces[start + j].is_none())
                .collect();
            if want.is_empty() {
                break;
            }
            if conn.is_none() {
                *conn = connect_node(state, addr, route).ok();
            }
            let Some(c) = conn.as_mut() else {
                any_failed = true;
                continue;
            };
            if !legacy[i] {
                let keys: Vec<Vec<u8>> = want.iter().map(|&j| chunk[j].to_vec()).collect();
                match c.get_objects(kamelio_net::protocol::objkind::ATTACHMENT, &keys) {
                    Ok(items) => {
                        any_answered = true;
                        for (key, _ver, object) in items {
                            let Ok(key32) = <[u8; 32]>::try_from(key.as_slice()) else {
                                // 形の壊れたキーの応答はこのノードの異常として扱う。
                                any_failed = true;
                                continue;
                            };
                            if kamelio_crypto::hash::sha256(&object) != key32 {
                                // 内容アドレスに合わない応答は、他のノードに正しい
                                // 内容があるかもしれないので「無い」と確定しない。
                                any_failed = true;
                                continue;
                            }
                            if let Some(&j) = want.iter().find(|&&j| chunk[j] == key32) {
                                pieces[start + j] = Some(object);
                            }
                        }
                        continue;
                    }
                    Err(kamelio_net::client::NetError::NodeError(_)) => {
                        // バッチを知らない古いノード。以後は 1 件ずつに落とす
                        // (この応答自体は「無い」と確定しないので answered にしない)。
                        legacy[i] = true;
                    }
                    Err(_) => {
                        *conn = None;
                        any_failed = true;
                        continue;
                    }
                }
            }
            // 従来の 1 件ずつの取得(バッチ非対応ノード用)。
            for &j in &want {
                if pieces[start + j].is_some() {
                    continue;
                }
                match c.get_object(kamelio_net::protocol::objkind::ATTACHMENT, &chunk[j]) {
                    Ok(Some((_v, b))) if kamelio_crypto::hash::sha256(&b) == chunk[j] => {
                        pieces[start + j] = Some(b);
                    }
                    Ok(Some(_)) => {
                        // 内容が壊れている(ハッシュ不一致)ノードは「無い」の根拠にしない。
                        any_failed = true;
                    }
                    Ok(None) => {
                        any_answered = true;
                    }
                    Err(kamelio_net::client::NetError::NodeError(_)) => {
                        // ノードエラーは一時的な拒否・障害と区別できないので不確定。
                        any_failed = true;
                    }
                    Err(_) => {
                        *conn = None;
                        any_failed = true;
                        break;
                    }
                }
            }
        }
    }
    match pieces.into_iter().collect::<Option<Vec<_>>>() {
        Some(p) => FetchOutcome::Found(p),
        None if any_answered && !any_failed => FetchOutcome::Missing,
        None => FetchOutcome::Failed,
    }
}

/// 復号済みのメディア(平文)。データ URL 化は出し手の役割で、キャッシュはバイトのまま持つ
/// (base64 に膨らませず、ブラウザ版はバイトを直接ワーカーから渡せるように)。
pub struct MediaBlob {
    pub mime: String,
    pub bytes: Vec<u8>,
    /// この平文を結果としてまだ取り出していないバッチの数。
    /// 並行するバッチが同じ参照を共有しても、すべての呼び出し側が取り出すまで
    /// 追い出さない(バッチ開始時に他のバッチの固定を外さない)。
    pins: u32,
}

/// 断片取得バッチ 1 回に載せる参照数の上限(ワーカーの占有時間とメモリを抑える)。
/// 超える分は複数バッチに分けて順に処理する。
const MAX_BATCH_REFS: usize = 16;
/// 1 回の断片取得バッチで扱う断片(暗号文)の合計上限。JS 側の並列取得と同じ 64 MiB。
/// 目録を検証したうえで参照ごとの断片数×PIECE_LEN を足し上げ、超える分は
/// 複数バッチに分割して処理する(1 参照が上限を超える構造は取得前に拒否する)。
const MAX_BATCH_CIPHER_BYTES: usize = 64 * 1024 * 1024;

/// 参照ごとのバッチ取得結果(メタ情報だけ。平文は media_cache に入る)。
#[derive(Clone, Debug, serde::Serialize)]
pub struct BatchMediaMeta {
    pub r: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mime: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

fn meta_ok(r: &str, mime: &str) -> BatchMediaMeta {
    BatchMediaMeta { r: r.to_owned(), ok: true, mime: mime.to_owned(), error: String::new() }
}

fn meta_err(r: &str, error: &str) -> BatchMediaMeta {
    BatchMediaMeta { r: r.to_owned(), ok: false, mime: String::new(), error: error.to_owned() }
}

/// キャッシュにあれば種類を返し、このバッチの結果として固定する(同じロック内で
/// 行う — 参照を確かめてから固定するまでの間に別バッチが取り出して消しうる)。
fn cache_mime_and_pin(state: &AppState, r: &str) -> Option<String> {
    let mut cache = state.media_cache.lock().ok()?;
    let (_, blob) = cache.iter_mut().find(|(k, _)| k == r)?;
    blob.pins = blob.pins.saturating_add(1);
    Some(blob.mime.clone())
}

/// このバッチが結果として固定した参照の固定を 1 つ外す(取得を中断したとき)。
/// 別バッチが同じ参照を固定していれば、その分は残す。
fn cache_unpin_refs(state: &AppState, refs: &[String]) {
    if let Ok(mut cache) = state.media_cache.lock() {
        for r in refs {
            let Some(pos) = cache.iter().position(|(k, _)| k == r) else { continue };
            if cache[pos].1.pins > 1 {
                cache[pos].1.pins -= 1;
            } else {
                cache.remove(pos);
            }
        }
    }
}

/// キャッシュに入れ、バイト上限を超えた分を古いものから捨てる。
/// 現在のバッチの結果(ピン留め)は、呼び出し側が取り出すまで追い出さない
/// (大きな正当バッチが 48 MiB を超えても、先頭の平文が後続の挿入で消えない)。
/// 同じ参照を並行する別バッチが既に取得・固定していれば、その平文を共有して
/// 固定を 1 つ増やす(どちらのバッチも取り出せる)。
fn cache_insert(state: &AppState, r: String, mime: String, bytes: Vec<u8>) {
    if let Ok(mut cache) = state.media_cache.lock() {
        if let Some(pos) = cache.iter().position(|(k, _)| *k == r) {
            if cache[pos].1.pins > 0 {
                cache[pos].1.pins = cache[pos].1.pins.saturating_add(1);
                return;
            }
            // 固定されていない古いエントリは残さない(再取得で二重に計上しない)。
            cache.remove(pos);
        }
        cache.push_back((r, MediaBlob { mime, bytes, pins: 1 }));
        let mut total: usize = cache.iter().map(|(k, v)| k.len() + v.bytes.len()).sum();
        while total > MAX_CACHE_BYTES && cache.len() > 1 {
            let Some(pos) = cache.iter().position(|(_, v)| v.pins == 0) else {
                break;
            };
            let Some((k, v)) = cache.remove(pos) else { break };
            total -= k.len() + v.bytes.len();
        }
    }
}

/// キャッシュから平文を取り出す(複製。テスト用。本番は取り出しと同時に保持を外す)。
#[cfg(test)]
pub(crate) fn take_media_blob_core(state: &AppState, r: &str) -> Option<(String, Vec<u8>)> {
    let cache = state.media_cache.lock().ok()?;
    cache
        .iter()
        .find(|(k, _)| k == r)
        .map(|(_, b)| (b.mime.clone(), b.bytes.clone()))
}

/// キャッシュから平文を取り出してこのバッチの固定を外す。他の並行バッチも同じ参照を
/// 固定している間は平文を残し、最後のバッチが取り出したときにエンジン側の保持を外す
/// (フロントの Media キャッシュへ渡した後は同じ平文を二重に持たない)。
pub(crate) fn take_media_blob_remove_core(state: &AppState, r: &str) -> Option<(String, Vec<u8>)> {
    let mut cache = state.media_cache.lock().ok()?;
    let pos = cache.iter().position(|(k, _)| k == r)?;
    if cache[pos].1.pins > 1 {
        cache[pos].1.pins -= 1;
        let b = &cache[pos].1;
        return Some((b.mime.clone(), b.bytes.clone()));
    }
    cache.remove(pos).map(|(_, b)| (b.mime, b.bytes))
}

/// バッチ取得の下準備(参照ごとの解析結果)。
struct ParsedRef {
    r: String,
    m: MediaRef,
}

/// 参照と集め終えた暗号文から復号だけを行う(ネットワークを使わない純粋な処理)。
/// ブラウザ版が JS 側で断片を並列取得したあと、復号・検証(長さ・チャンク認証・
/// 平文ハッシュ・種類の一致)をエンジンに委ねるための経路。検査は fetch の経路と同じ。
pub(crate) fn decrypt_media_ref_core(r: &str, ciphertext: &[u8]) -> Result<(String, Vec<u8>), String> {
    let m = parse_ref(r).ok_or("bad media ref")?;
    // 組み立てた暗号文の上限: 宣言チャンク数からの理論最大(1 チャンクあたり
    // 64 KiB + 認証タグ等 80、ヘッダ 12)を超えるものは受け付けない(悪意ある参照での
    // メモリ圧迫を防ぐ)。実際の検証は decrypt_attachment が厳密に行う。
    let max_blob = (m.chunks as usize)
        .checked_mul(kamelio_core::attachment::CHUNK_SIZE + 80)
        .and_then(|v| v.checked_add(12))
        .ok_or("bad media")?;
    if ciphertext.len() > max_blob {
        return Err("bad media".into());
    }
    let manifest = AttachmentManifest {
        key: zeroize::Zeroizing::new(*m.key),
        plaintext_hash: m.hash,
        plaintext_len: m.len,
        chunk_count: m.chunks,
    };
    let plain = decrypt_attachment(ciphertext, &manifest).map_err(|_| "media decrypt failed".to_string())?;
    if sniff_mime(&plain) != Some(m.mime) {
        return Err("bad media type".into());
    }
    Ok((m.mime.to_owned(), plain.to_vec()))
}

/// メディアの探索に使うノードの一覧(ブラウザ版の JS 並列取得が同じ順で当たるように)。
pub(crate) fn media_search_nodes_core(state: &AppState) -> Vec<String> {
    let own = own_node_addrs(state);
    state
        .app_data
        .lock()
        .map(|d| search_nodes(&d, &own))
        .unwrap_or_default()
}

/// 参照群をまとめて取得・復号し、平文をキャッシュに入れる。
///
/// 目録と断片は画像をまたいでハッシュを集め、バッチの往復(`fetch_objects_verified`)で
/// 取る — 画像 1 枚ごとの逐次往復に比べて、画面ぶんの取得が 2〜4 往復に収まる。
/// 世代と探索先は同じ persist_lock の下で確定し、ネットワーク待ちの間にアカウントが
/// 切り替わっていたら復号結果もキャッシュも新しいアカウントへ持ち越さない。
pub(crate) fn fetch_media_into_cache(state: &AppState, refs: &[String]) -> Vec<BatchMediaMeta> {
    // 重複を落として順序を保つ(最初の出現を残す)。
    let mut uniq: Vec<&str> = Vec::with_capacity(refs.len());
    for r in refs {
        let r = r.as_str();
        if !uniq.contains(&r) {
            uniq.push(r);
        }
    }
    // このバッチが結果として固定した参照(キャッシュヒットと新規取得の両方)も持つ。
    // 中断時はこの分だけ固定を外し、並行する別バッチの固定は残す。
    let mut out = MediaBatchOut {
        metas: std::collections::HashMap::new(),
        pinned: Vec::new(),
    };
    let mut pending: Vec<ParsedRef> = Vec::new();
    for r in uniq.iter() {
        if let Some(mime) = cache_mime_and_pin(state, r) {
            // このバッチの結果として取り出されるまでは追い出さない。
            out.pinned.push((*r).to_owned());
            out.metas.insert((*r).to_owned(), meta_ok(r, &mime));
            continue;
        }
        match parse_ref(r) {
            Some(m) => pending.push(ParsedRef { r: (*r).to_owned(), m }),
            None => {
                out.metas.insert((*r).to_owned(), meta_err(r, "bad media ref"));
            }
        }
    }
    if pending.is_empty() {
        return uniq.iter().map(|r| out.metas.remove(*r).unwrap()).collect();
    }

    let own = own_node_addrs(state);
    let (gen, nodes, route) = {
        let _persist = match state.persist_lock.lock() {
            Ok(g) => g,
            Err(_) => {
                cache_unpin_refs(state, &out.pinned);
                return err_all(&uniq, "lock poisoned");
            }
        };
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let d = match state.app_data.lock() {
            Ok(d) => d,
            Err(_) => {
                cache_unpin_refs(state, &out.pinned);
                return err_all(&uniq, "lock poisoned");
            }
        };
        (gen, search_nodes(&d, &own), NetRoute::from_data(&d))
    };
    // 内容アドレスの検証: キー = 内容の SHA-256 に合うものだけを値として採用する。
    let verify = |k: &[u8], b: &[u8]| -> Option<Vec<u8>> {
        if k.len() == 32 && kamelio_crypto::hash::sha256(b)[..] == *k {
            Some(b.to_vec())
        } else {
            None
        }
    };

    // 参照数と断片の暗号文バイト数の両方で有界なバッチに分けて順に処理する。
    // 合計が上限を超えても、正当な参照を "batch too large" で落とさず、
    // 後ろのバッチで取得する(結果は uniq の順に返す)。
    let mut rest = pending;
    while !rest.is_empty() {
        let chunk_n = MAX_BATCH_REFS.min(rest.len());
        let chunk: Vec<ParsedRef> = rest.drain(..chunk_n).collect();
        if fetch_media_chunk(state, gen, &nodes, route, &verify, chunk, &mut out) {
            cache_unpin_refs(state, &out.pinned);
            return err_all(&uniq, crate::engine::social::ACCOUNT_SWITCHED);
        }
    }

    uniq.iter()
        .map(|r| out.metas.remove(*r).unwrap_or_else(|| meta_err(r, "media not found")))
        .collect()
}

/// バッチ取得の出力(参照ごとの結果と、このバッチが固定したキャッシュ参照)。
struct MediaBatchOut {
    metas: std::collections::HashMap<String, BatchMediaMeta>,
    pinned: Vec<String>,
}

/// 目録を取得・構造検査した参照。断片の取得予算を計算する材料も持つ。
struct WaitingMedia {
    r: String,
    m: MediaRef,
    hashes: Vec<[u8; 32]>,
    expected_cipher_len: usize,
    slot_bytes: usize,
}

/// 参照チャンク(最大 MAX_BATCH_REFS 件)を目録 → 断片の順で取得・復号する。
/// 断片は MAX_BATCH_CIPHER_BYTES に収まる複数のサブバッチへ分割して取りに行く。
/// 世代が切り替わっていたら true を返す(呼び出し側が全体を中断する)。
fn fetch_media_chunk(
    state: &AppState,
    gen: u64,
    nodes: &[String],
    route: NetRoute,
    verify: VerifyFn<'_, Vec<u8>>,
    chunk: Vec<ParsedRef>,
    out: &mut MediaBatchOut,
) -> bool {
    let MediaBatchOut { metas, pinned } = out;
    // フェーズ 1: このチャンクの目録をまとめて取る。
    let index_keys: Vec<Vec<u8>> = chunk.iter().map(|p| p.m.index.to_vec()).collect();
    let (indices, _) = {
        let mut conns = NodeConns::new(state, nodes, route);
        conns.fetch_objects_verified(
            kamelio_net::protocol::objkind::ATTACHMENT,
            &index_keys,
            verify,
        )
    };

    // 目録を解釈し、検証済みの参照を集める(画像ごとに断片を連続して並べる)。
    let mut waiting: Vec<WaitingMedia> = Vec::new();
    for p in chunk {
        let Some(index) = indices.get(p.m.index.as_slice()) else {
            metas.insert(p.r.clone(), meta_err(&p.r, "media not found"));
            continue;
        };
        if index.is_empty() || index.len() % 32 != 0 {
            metas.insert(p.r.clone(), meta_err(&p.r, "bad media index"));
            continue;
        }
        let piece_count = index.len() / 32;
        if piece_count > MAX_PIECES {
            metas.insert(p.r.clone(), meta_err(&p.r, "bad media index"));
            continue;
        }
        // 暗号文はヘッダー 12 + 平文長 + チャンクごと 20 バイト。参照の平文長・
        // チャンク数から決まる断片数と目録の件数が一致しない参照は、断片を
        // 取りに行く前に捨てる(巨大な目録でのメモリ圧迫を防ぐ)。
        let Some(expected_cipher_len) = expected_cipher_len(&p.m) else {
            metas.insert(p.r.clone(), meta_err(&p.r, "bad media"));
            continue;
        };
        let expected_pieces = expected_cipher_len.div_ceil(PIECE_LEN);
        if piece_count != expected_pieces {
            metas.insert(p.r.clone(), meta_err(&p.r, "bad media index"));
            continue;
        }
        // 1 参照の理論最大は PIECE_LEN×断片数。単体でバッチ上限を超える構造は
        // 断片を取りに行く前に拒否する(parse_ref の上限と合わせ通常は起こらない)。
        let Some(slot_bytes) = piece_count.checked_mul(PIECE_LEN) else {
            metas.insert(p.r.clone(), meta_err(&p.r, "bad media index"));
            continue;
        };
        if slot_bytes > MAX_BATCH_CIPHER_BYTES {
            metas.insert(p.r.clone(), meta_err(&p.r, "bad media index"));
            continue;
        }
        let hashes: Vec<[u8; 32]> = index
            .chunks(32)
            .map(|h| <[u8; 32]>::try_from(h).unwrap_or([0u8; 32]))
            .collect();
        waiting.push(WaitingMedia {
            r: p.r,
            m: p.m,
            hashes,
            expected_cipher_len,
            slot_bytes,
        });
    }

    // フェーズ 2: 断片の予算(MAX_BATCH_CIPHER_BYTES)に収まるサブバッチへ分けて取る。
    while !waiting.is_empty() {
        let mut end = 0usize;
        let mut total = 0usize;
        while end < waiting.len() {
            let Some(next) = total.checked_add(waiting[end].slot_bytes) else {
                break;
            };
            if next > MAX_BATCH_CIPHER_BYTES {
                break;
            }
            total = next;
            end += 1;
        }
        if end == 0 {
            // slot_bytes は単体で上限以下と確認済みなので通常は起きない。
            let w = waiting.remove(0);
            metas.insert(w.r.clone(), meta_err(&w.r, "bad media index"));
            continue;
        }
        let batch: Vec<WaitingMedia> = waiting.drain(..end).collect();
        let mut piece_keys: Vec<Vec<u8>> = Vec::new();
        for w in &batch {
            for h in &w.hashes {
                piece_keys.push(h.to_vec());
            }
        }
        // サブバッチごとに接続を新しくする。前のサブバッチの復号に時間がかかり
        // ノードのアイドルタイムアウトで接続が閉じられていても、次のサブバッチを
        // 取得できるようにする(閉じた接続を掴んだままだと media not found になる)。
        let (pieces, _) = {
            let mut conns = NodeConns::new(state, nodes, route);
            conns.fetch_objects_verified(
                kamelio_net::protocol::objkind::ATTACHMENT,
                &piece_keys,
                verify,
            )
        };
        for w in batch {
            let mut blob: Option<Vec<u8>> = Some(Vec::new());
            for (idx, h) in w.hashes.iter().enumerate() {
                let Some(piece) = pieces.get(h.as_slice()) else {
                    metas.insert(w.r.clone(), meta_err(&w.r, "media not found"));
                    blob = None;
                    break;
                };
                let last = idx + 1 == w.hashes.len();
                // 断片は最終断片以外ちょうど PIECE_LEN、最終断片は 1..=PIECE_LEN。
                if (!last && piece.len() != PIECE_LEN)
                    || piece.is_empty()
                    || piece.len() > PIECE_LEN
                {
                    metas.insert(w.r.clone(), meta_err(&w.r, "bad media"));
                    blob = None;
                    break;
                }
                if let Some(b) = blob.as_mut() {
                    let Some(next_len) = b.len().checked_add(piece.len()) else {
                        metas.insert(w.r.clone(), meta_err(&w.r, "bad media"));
                        blob = None;
                        break;
                    };
                    if next_len > w.expected_cipher_len {
                        metas.insert(w.r.clone(), meta_err(&w.r, "bad media"));
                        blob = None;
                        break;
                    }
                    b.extend_from_slice(piece);
                }
            }
            let Some(blob) = blob else { continue };
            if blob.len() != w.expected_cipher_len {
                metas.insert(w.r.clone(), meta_err(&w.r, "bad media"));
                continue;
            }
            // 復号と検証(長さ・チャンク認証・平文ハッシュ・種類の一致)は JS 並列取得の
            // 経路と同じ純粋な処理に揃える。
            let plain = match decrypt_media_ref_core(&w.r, &blob) {
                Ok((_, p)) => p,
                Err(e) => {
                    metas.insert(w.r.clone(), meta_err(&w.r, &e));
                    continue;
                }
            };
            // 世代の照合: 切り替わっていたらキャッシュにも結果にも出さない。
            {
                let _persist = match state.persist_lock.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        metas.insert(w.r.clone(), meta_err(&w.r, "lock poisoned"));
                        continue;
                    }
                };
                if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
                    return true;
                }
                cache_insert(state, w.r.clone(), w.m.mime.to_owned(), plain.to_vec());
                pinned.push(w.r.clone());
            }
            metas.insert(w.r.clone(), meta_ok(&w.r, w.m.mime));
        }
    }
    false
}

fn err_all(uniq: &[&str], error: &str) -> Vec<BatchMediaMeta> {
    uniq.iter().map(|r| meta_err(r, error)).collect()
}

/// 参照の画像を取得・復号し、データ URL で返す(手元のメモリにだけ一時保持する)。
#[tauri::command(async)]
pub fn get_media(r: String, state: tauri::State<AppState>) -> Result<String, String> {
    get_media_core(&state, r)
}

pub(crate) fn get_media_core(state: &AppState, r: String) -> Result<String, String> {
    let metas = fetch_media_into_cache(state, std::slice::from_ref(&r));
    if let Some(m) = metas.first() {
        if !m.ok {
            return Err(m.error.clone());
        }
    }
    let Some((mime, bytes)) = take_media_blob_remove_core(state, &r) else {
        return Err("media not found".into());
    };
    Ok(format!("data:{};base64,{}", mime, b64_encode(&bytes)))
}

/// メディアの探索に使うノードの一覧(ブラウザ版の JS 並列取得がエンジンと同じ順で
/// ノードを当たれるように)。
#[tauri::command(async)]
pub fn get_media_nodes(state: tauri::State<AppState>) -> Result<Vec<String>, String> {
    Ok(media_search_nodes_core(&state))
}

/// ブラウザ版用: 参照群をまとめて取得・復号し、結果のメタ情報だけを返す。
/// 平文は `kamelio_take_media` でバイトのまま取り出す(base64・JSON を経由しない)。
#[tauri::command(async)]
pub fn get_media_batch_meta(refs: Vec<String>, state: tauri::State<AppState>) -> Result<Vec<BatchMediaMeta>, String> {
    let metas = fetch_media_into_cache(&state, &refs);
    // ブラウザ版は直後に `kamelio_take_media` で平文を取り出す。ネイティブには
    // その経路が無いため、返すだけの呼び出しで固定したままにしない。
    #[cfg(not(kamelio_web))]
    for m in &metas {
        if m.ok {
            let _ = take_media_blob_remove_core(&state, &m.r);
        }
    }
    Ok(metas)
}

/// デスクトップ/Android 用: 参照群をまとめて取得・復号し、データ URL で返す。
/// 往復はブラウザ版と同じくバッチ化される(画像ごとの逐次往復ではない)。
#[derive(Clone, serde::Serialize)]
pub struct BatchMediaUrl {
    pub r: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[tauri::command(async)]
pub fn get_media_batch(refs: Vec<String>, state: tauri::State<AppState>) -> Result<Vec<BatchMediaUrl>, String> {
    let metas = fetch_media_into_cache(&state, &refs);
    Ok(metas
        .into_iter()
        .map(|m| {
            if !m.ok {
                return BatchMediaUrl { r: m.r, url: None, error: m.error };
            }
            match take_media_blob_remove_core(&state, &m.r) {
                Some((mime, bytes)) => BatchMediaUrl {
                    r: m.r,
                    url: Some(format!("data:{};base64,{}", mime, b64_encode(&bytes))),
                    error: String::new(),
                },
                None => BatchMediaUrl { r: m.r, url: None, error: "media not found".into() },
            }
        })
        .collect())
}

/// 自分が公開した添付(投稿・アバター)の保管期限を延ばす(全ノードに置き直す)。
/// 1 件でも全ノードで見つからないものは延長しようがないので飛ばす。
pub(crate) fn refresh_own_media(state: &AppState, gen: u64) -> Result<(), String> {
    refresh_own_media_impl(state, gen, || {})
}

pub(crate) fn refresh_own_media_impl(
    state: &AppState,
    gen: u64,
    before_commit: impl Fn(),
) -> Result<(), String> {
    let own = own_node_addrs(state);
    let (refs, nodes, route, revoked) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        (
            d.own_attachments.clone(),
            effective_nodes(&d, &own),
            NetRoute::from_data(&d),
            d.device_revoked,
        )
    };
    if revoked {
        return Err("device revoked".into());
    }
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let mut conns: Vec<(String, Option<BoxedNodeClient>)> =
        nodes.iter().map(|a| (a.clone(), None)).collect();
    let mut failed = false;
    // 恒久的に無い・壊れた参照は延長しようがないので、再試行対象の失敗にせず
    // own_attachments から外す(残すと毎日の再試行で全添付を取得・再送し続ける)。
    let mut prune: Vec<String> = Vec::new();
    for r in &refs {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let Some(m) = parse_ref(r) else {
            prune.push(r.clone());
            continue;
        };
        let index = match get_verified(&mut conns, state, &m.index, route) {
            FetchOutcome::Found(v) => v,
            FetchOutcome::Missing => {
                prune.push(r.clone());
                continue;
            }
            FetchOutcome::Failed => {
                failed = true;
                continue;
            }
        };
        if index.is_empty() || index.len() % 32 != 0 || index.len() / 32 > MAX_PIECES {
            prune.push(r.clone());
            continue;
        }
        let hashes: Vec<[u8; 32]> = index
            .chunks(32)
            .map(|h| <[u8; 32]>::try_from(h).unwrap_or([0u8; 32]))
            .collect();
        let pieces = match get_pieces_verified(&mut conns, state, &hashes, route) {
            FetchOutcome::Found(p) => p,
            FetchOutcome::Missing => {
                prune.push(r.clone());
                continue;
            }
            FetchOutcome::Failed => {
                failed = true;
                continue;
            }
        };
        let mut objects: Vec<([u8; 32], Vec<u8>)> = hashes.iter().copied().zip(pieces).collect();
        objects.push((m.index, index));
        let borrowed: Vec<([u8; 32], &[u8])> =
            objects.iter().map(|(h, b)| (*h, b.as_slice())).collect();
        // 目録と断片の取得でネットワーク待ちをした後なので、put の境界でも
        // 世代を確かめる(API 側でも最初の投入前に強制する)。
        before_commit();
        ensure_generation_current(state, gen)?;
        let stored = put_objects(state, &nodes, &borrowed, gen, route)?;
        if stored == 0 {
            // どのノードにも置けなかった=延長できていない。成功として時刻を
            // 進めると 7 日後まで再試行されず、期限切れにつながる。
            failed = true;
        }
    }
    if !prune.is_empty() {
        if let Ok(_persist) = state.persist_lock.lock() {
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
                && with_app_data(state, |d| {
                    d.own_attachments.retain(|x| !prune.iter().any(|p| p == x));
                })
                .is_ok()
            {
                let _ = crate::persist_vault_locked(state);
            }
        }
    }
    if failed {
        return Err("attachment refresh incomplete".into());
    }
    Ok(())
}

/// 自分の添付を期限延長の対象として覚える(新しいものを先頭に、上限つき)。
pub(crate) fn remember_own_attachments(d: &mut AppData, refs: &[String]) {
    for r in refs {
        d.own_attachments.retain(|x| x != r);
        d.own_attachments.insert(0, r.clone());
    }
    d.own_attachments.truncate(MAX_OWN_ATTACHMENTS);
}

#[cfg(all(test, not(kamelio_web)))]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
        for n in 0..40usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(b64_decode(&b64_encode(&data)).unwrap(), data);
        }
        assert_eq!(b64_encode(b"Man"), "TWFu");
        assert_eq!(b64_decode("TWE=").unwrap(), b"Ma");
        assert!(b64_decode("@@@@").is_none());
    }

    #[test]
    fn concurrent_media_batches_keep_results_until_each_take() {
        let state = AppState::new(
            std::path::PathBuf::from("."),
            std::path::PathBuf::from("."),
            None,
        );
        let a = "r-a".to_string();
        // バッチ 1 が A を入れる。
        cache_insert(&state, a.clone(), "image/png".into(), b"a".to_vec());
        // バッチ 2 も同じ参照を取得して固定する(内容は同じ参照なので既存の平文を共有)。
        cache_insert(&state, a.clone(), "image/png".into(), b"a".to_vec());
        let first = take_media_blob_remove_core(&state, &a).expect("batch 1 takes A");
        assert_eq!(first.1, b"a");
        assert!(
            state.media_cache.lock().unwrap().iter().any(|(k, _)| k == &a),
            "another batch still holds a pin"
        );
        // バッチ 1 は A を固定したまま、別の大きなバッチが上限を超えて入る。
        // 以前はバッチ開始時に全固定を外していたため A がここで追い出された。
        let big = vec![1u8; MAX_CACHE_BYTES / 2 + 1];
        cache_insert(&state, "r-big1".into(), "image/png".into(), big.clone());
        cache_insert(&state, "r-big2".into(), "image/png".into(), big.clone());
        // バッチ 2 が取り出すまで A は残る。
        let second = take_media_blob_remove_core(&state, &a).expect("batch 2 still gets A");
        assert_eq!(second.1, b"a");
        assert!(!state.media_cache.lock().unwrap().iter().any(|(k, _)| k == &a));
        // 大きなバッチの結果も上限を超えたまま取り出せる。
        assert_eq!(
            take_media_blob_remove_core(&state, "r-big1").unwrap().1.len(),
            big.len()
        );
        assert_eq!(
            take_media_blob_remove_core(&state, "r-big2").unwrap().1.len(),
            big.len()
        );
        assert!(state.media_cache.lock().unwrap().is_empty());
    }

    #[test]
    fn cache_unpin_releases_only_the_interrupted_batch_pin() {
        let state = AppState::new(
            std::path::PathBuf::from("."),
            std::path::PathBuf::from("."),
            None,
        );
        let r = "r-shared".to_string();
        cache_insert(&state, r.clone(), "image/png".into(), b"x".to_vec());
        // 別バッチも同じ参照を固定する(2 バッチ分)。
        assert_eq!(cache_mime_and_pin(&state, &r).as_deref(), Some("image/png"));
        // 片方の取得が中断して固定を外しても、もう片方の分は残る。
        cache_unpin_refs(&state, std::slice::from_ref(&r));
        assert!(cache_mime_and_pin(&state, &r).is_some());
        // 2 回分(残っていた固定 + 上の確認の固定)を外すと消える。
        cache_unpin_refs(&state, &[r.clone(), r.clone()]);
        assert!(state.media_cache.lock().unwrap().is_empty());
    }

    #[test]
    fn media_refs_are_validated() {
        let ok = format!(
            "km1|image/png|10|1|{}|{}|{}",
            "aa".repeat(32),
            "bb".repeat(32),
            "cc".repeat(32)
        );
        assert!(parse_ref(&ok).is_some());
        // 種類・長さ・チャンク数の不整合、余計な欄は拒否する。
        let svg = ok.replace("image/png", "image/svg+xml");
        assert!(parse_ref(&svg).is_none());
        let chunks = ok.replace("|10|1|", "|10|2|");
        assert!(parse_ref(&chunks).is_none());
        assert!(parse_ref(&format!("{ok}|x")).is_none());
        let huge = ok.replace("|10|1|", &format!("|{}|1|", MAX_MEDIA_BYTES + 1));
        assert!(parse_ref(&huge).is_none());
    }

    #[test]
    fn only_raster_images_are_sniffed() {
        assert_eq!(sniff_mime(&[0xff, 0xd8, 0xff, 0xe0]), Some("image/jpeg"));
        assert_eq!(sniff_mime(b"GIF89a...."), Some("image/gif"));
        assert_eq!(sniff_mime(b"<svg xmlns"), None);
        assert_eq!(sniff_mime(b"\0\0\0\x20ftypisom\0\0"), Some("video/mp4"));
        // 同じ ISO-BMFF でも画像(AVIF・HEIC)や QuickTime は動画として扱わない。
        assert_eq!(sniff_mime(b"\0\0\0\x20ftypavif\0\0"), None);
        assert_eq!(sniff_mime(b"\0\0\0\x20ftypheic\0\0"), None);
        assert_eq!(sniff_mime(b"\0\0\0\x20ftypqt  \0\0"), None);
        assert_eq!(
            sniff_mime(&[0x1a, 0x45, 0xdf, 0xa3, 1, 0]),
            Some("video/webm")
        );
        assert_eq!(sniff_mime(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
    }

    #[derive(Clone, Copy)]
    enum FakeReply {
        WrongHash,
        NodeError,
        Absent,
    }

    fn fake_media_node(reply: FakeReply) -> String {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(mut s) = stream else { continue };
                std::thread::spawn(move || loop {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).is_err() {
                        break;
                    }
                    let n = u32::from_be_bytes(len) as usize;
                    if n > kamelio_net::protocol::MAX_FRAME_LEN as usize {
                        break;
                    }
                    let mut body = vec![0u8; n];
                    if s.read_exact(&mut body).is_err() {
                        break;
                    }
                    let resp = match kamelio_net::protocol::Request::decode(&body) {
                        Ok(req) => match reply {
                            FakeReply::NodeError => {
                                kamelio_net::protocol::Response::Error("InvalidObject".into())
                            }
                            FakeReply::WrongHash => match &req {
                                kamelio_net::protocol::Request::GetObject { .. } => {
                                    kamelio_net::protocol::Response::Object {
                                        version: 1,
                                        object: vec![0xAA, 0xBB, 0xCC],
                                    }
                                }
                                kamelio_net::protocol::Request::GetObjects { keys, .. } => {
                                    kamelio_net::protocol::Response::Objects {
                                        items: keys
                                            .iter()
                                            .cloned()
                                            .map(|k| (k, 1, vec![0xAA, 0xBB, 0xCC]))
                                            .collect(),
                                    }
                                }
                                _ => kamelio_net::protocol::Response::NotFound,
                            },
                            FakeReply::Absent => match &req {
                                kamelio_net::protocol::Request::GetObject { .. } => {
                                    kamelio_net::protocol::Response::NotFound
                                }
                                kamelio_net::protocol::Request::GetObjects { .. } => {
                                    kamelio_net::protocol::Response::Objects { items: Vec::new() }
                                }
                                _ => kamelio_net::protocol::Response::NotFound,
                            },
                        },
                        Err(_) => kamelio_net::protocol::Response::Error("malformed-request".into()),
                    };
                    let Ok(encoded) = resp.encode() else { break };
                    if s.write_all(&(encoded.len() as u32).to_be_bytes()).is_err()
                        || s.write_all(&encoded).is_err()
                    {
                        break;
                    }
                    let _ = s.flush();
                });
            }
        });
        addr
    }

    fn media_test_conns(addrs: &[String]) -> Vec<(String, Option<BoxedNodeClient>)> {
        addrs
            .iter()
            .map(|a| {
                (
                    a.clone(),
                    Some(kamelio_net::NodeClient::connect(a).unwrap().boxed()),
                )
            })
            .collect()
    }

    /// 自分の添付の削除は、全ノードが綺麗に「無い」と答えたときだけ。
    /// 内容不一致やノードエラーは不確定(Failed)として延長対象に残す。
    #[test]
    fn own_attachment_prune_treats_corrupt_and_node_error_as_inconclusive() {
        let state = AppState::new(
            std::path::PathBuf::from("."),
            std::path::PathBuf::from("."),
            None,
        );
        let route = NetRoute::from_data(&state.app_data.lock().unwrap());
        let hash = [7u8; 32];
        let wrong = fake_media_node(FakeReply::WrongHash);
        let error = fake_media_node(FakeReply::NodeError);
        let absent1 = fake_media_node(FakeReply::Absent);
        let absent2 = fake_media_node(FakeReply::Absent);

        let mut conns = media_test_conns(&[wrong.clone(), absent1.clone()]);
        assert!(matches!(
            get_verified(&mut conns, &state, &hash, route),
            FetchOutcome::Failed
        ));
        let mut conns = media_test_conns(&[error.clone(), absent1.clone()]);
        assert!(matches!(
            get_verified(&mut conns, &state, &hash, route),
            FetchOutcome::Failed
        ));
        let mut conns = media_test_conns(&[absent1.clone(), absent2.clone()]);
        assert!(matches!(
            get_verified(&mut conns, &state, &hash, route),
            FetchOutcome::Missing
        ));

        let hashes = [[9u8; 32], [8u8; 32]];
        let mut conns = media_test_conns(&[wrong, absent1.clone()]);
        assert!(matches!(
            get_pieces_verified(&mut conns, &state, &hashes, route),
            FetchOutcome::Failed
        ));
        let mut conns = media_test_conns(&[absent1, absent2]);
        assert!(matches!(
            get_pieces_verified(&mut conns, &state, &hashes, route),
            FetchOutcome::Missing
        ));
    }
}
