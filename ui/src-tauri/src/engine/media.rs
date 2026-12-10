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
/// 断片の保管期限(ノードの上限 90 日より短く、投稿と同じ 30 日)。
const MEDIA_TTL_SECS: u64 = 30 * 86400;
/// 復号済み画像の手元キャッシュの上限(バイト、data URL の文字数)。
const MAX_CACHE_BYTES: usize = 48 * 1024 * 1024;

/// MP4 として受け付ける主ブランド(ftyp の直後の 4 バイト)。
const MP4_BRANDS: &[&[u8]] = &[
    b"isom", b"iso2", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"avc1", b"dash", b"M4V ",
];

/// 受け付ける画像・動画の種類。中身の先頭バイトで判定し、利用者・相手の申告は信用しない
/// (SVG などスクリプトを含みうる形式は扱わない)。動画は MP4(ftyp)と WebM だけ。
fn sniff_mime(b: &[u8]) -> Option<&'static str> {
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
    // 暗号化と複製には時間がかかりうる。開始時の世代を覚え、最初の put の
    // 直前に照合する(切り替え後のプロセスから旧アカウントの画像を出さない)。
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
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
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let stored = put_objects(state, &nodes, &objects, gen)?;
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
) -> Result<usize, String> {
    let now = now();
    let mut ok_nodes = 0usize;
    let mut committed = false;
    for addr in nodes.iter().take(MAX_UPLOAD_NODES) {
        let Ok(mut conn) = connect_node(state, addr) else {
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

/// 内容アドレスのオブジェクトを、ハッシュが合うものが見つかるまでノードを順に当たって得る。
fn get_verified(
    conns: &mut [(String, Option<BoxedNodeClient>)],
    state: &AppState,
    hash: &[u8; 32],
) -> Option<Vec<u8>> {
    for (addr, conn) in conns.iter_mut() {
        if conn.is_none() {
            *conn = connect_node(state, addr).ok();
        }
        let Some(c) = conn.as_mut() else { continue };
        match c.get_object(kamelio_net::protocol::objkind::ATTACHMENT, hash) {
            Ok(Some((_v, b))) if kamelio_crypto::hash::sha256(&b) == *hash => return Some(b),
            Ok(_) | Err(kamelio_net::client::NetError::NodeError(_)) => {}
            Err(_) => *conn = None,
        }
    }
    None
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
) -> Option<Vec<Vec<u8>>> {
    let mut pieces: Vec<Option<Vec<u8>>> = hashes.iter().map(|_| None).collect();
    // バッチ非対応と分かったノードの番号(この取得の間だけ覚える)。
    let mut legacy: Vec<bool> = conns.iter().map(|_| false).collect();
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
                *conn = connect_node(state, addr).ok();
            }
            let Some(c) = conn.as_mut() else { continue };
            if !legacy[i] {
                let keys: Vec<Vec<u8>> = want.iter().map(|&j| chunk[j].to_vec()).collect();
                match c.get_objects(kamelio_net::protocol::objkind::ATTACHMENT, &keys) {
                    Ok(items) => {
                        for (key, _ver, object) in items {
                            let Ok(key32) = <[u8; 32]>::try_from(key.as_slice()) else {
                                continue;
                            };
                            if kamelio_crypto::hash::sha256(&object) != key32 {
                                continue;
                            }
                            if let Some(&j) = want.iter().find(|&&j| chunk[j] == key32) {
                                pieces[start + j] = Some(object);
                            }
                        }
                        continue;
                    }
                    Err(kamelio_net::client::NetError::NodeError(_)) => {
                        // バッチを知らない古いノード。以後は 1 件ずつに落とす。
                        legacy[i] = true;
                    }
                    Err(_) => {
                        *conn = None;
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
                    Ok(_) | Err(kamelio_net::client::NetError::NodeError(_)) => {}
                    Err(_) => {
                        *conn = None;
                        break;
                    }
                }
            }
        }
    }
    pieces.into_iter().collect::<Option<Vec<_>>>()
}

/// 参照の画像を取得・復号し、データ URL で返す(手元のメモリにだけ一時保持する)。
#[tauri::command(async)]
pub fn get_media(r: String, state: tauri::State<AppState>) -> Result<String, String> {
    get_media_core(&state, r)
}

pub(crate) fn get_media_core(state: &AppState, r: String) -> Result<String, String> {
    if let Ok(cache) = state.media_cache.lock() {
        if let Some((_, url)) = cache.iter().find(|(k, _)| *k == r) {
            return Ok(url.clone());
        }
    }
    let m = parse_ref(&r).ok_or("bad media ref")?;
    let own = own_node_addrs(state);
    // 世代と探索先を同じ persist_lock の下で確定する。ネットワーク待ちの間に
    // アカウントが切り替わっていたら、復号結果もキャッシュも新しいアカウントへ持ち越さない。
    let (gen, nodes) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let nodes = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| search_nodes(&d, &own))?;
        (gen, nodes)
    };
    let mut conns: Vec<(String, Option<BoxedNodeClient>)> =
        nodes.into_iter().map(|a| (a, None)).collect();
    let index = get_verified(&mut conns, state, &m.index).ok_or("media not found")?;
    if index.is_empty() || index.len() % 32 != 0 || index.len() / 32 > MAX_PIECES {
        return Err("bad media index".into());
    }
    let hashes: Vec<[u8; 32]> = index
        .chunks(32)
        .map(|h| <[u8; 32]>::try_from(h).unwrap_or([0u8; 32]))
        .collect();
    let pieces = get_pieces_verified(&mut conns, state, &hashes).ok_or("media not found")?;
    let mut blob = Vec::new();
    for piece in pieces {
        if blob.len() + piece.len() > MAX_MEDIA_BYTES * 2 {
            return Err("bad media".into());
        }
        blob.extend_from_slice(&piece);
    }
    let manifest = AttachmentManifest {
        key: zeroize::Zeroizing::new(*m.key),
        plaintext_hash: m.hash,
        plaintext_len: m.len,
        chunk_count: m.chunks,
    };
    let plain =
        decrypt_attachment(&blob, &manifest).map_err(|_| "media decrypt failed".to_string())?;
    // 申告と中身の種類が違うもの(画像に見せかけた別形式)は表示しない。
    if sniff_mime(&plain) != Some(m.mime) {
        return Err("bad media type".into());
    }
    let url = format!("data:{};base64,{}", m.mime, b64_encode(&plain));
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(crate::engine::social::ACCOUNT_SWITCHED.into());
        }
        if let Ok(mut cache) = state.media_cache.lock() {
            cache.push_back((r, url.clone()));
            let mut total: usize = cache.iter().map(|(k, v)| k.len() + v.len()).sum();
            while total > MAX_CACHE_BYTES {
                let Some((k, v)) = cache.pop_front() else {
                    break;
                };
                total -= k.len() + v.len();
            }
        }
    }
    Ok(url)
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
    let (refs, nodes) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        (d.own_attachments.clone(), effective_nodes(&d, &own))
    };
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let mut conns: Vec<(String, Option<BoxedNodeClient>)> =
        nodes.iter().map(|a| (a.clone(), None)).collect();
    for r in &refs {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let Some(m) = parse_ref(r) else { continue };
        let Some(index) = get_verified(&mut conns, state, &m.index) else {
            continue;
        };
        if index.is_empty() || index.len() % 32 != 0 || index.len() / 32 > MAX_PIECES {
            continue;
        }
        let hashes: Vec<[u8; 32]> = index
            .chunks(32)
            .map(|h| <[u8; 32]>::try_from(h).unwrap_or([0u8; 32]))
            .collect();
        let Some(pieces) = get_pieces_verified(&mut conns, state, &hashes) else {
            continue;
        };
        let mut objects: Vec<([u8; 32], Vec<u8>)> = hashes.iter().copied().zip(pieces).collect();
        objects.push((m.index, index));
        let borrowed: Vec<([u8; 32], &[u8])> =
            objects.iter().map(|(h, b)| (*h, b.as_slice())).collect();
        // 目録と断片の取得でネットワーク待ちをした後なので、put の境界でも
        // 世代を確かめる(API 側でも最初の投入前に強制する)。
        before_commit();
        ensure_generation_current(state, gen)?;
        let _ = put_objects(state, &nodes, &borrowed, gen)?;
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
}
