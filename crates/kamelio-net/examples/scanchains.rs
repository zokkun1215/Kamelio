//! scanchains — ノード上の全投稿を著者・端末ごとに集め、ハッシュ連鎖の健全性を検査する
//! (読み取りだけ)。フォロー中タイムラインが進まない原因調査用。
//! 使い方: cargo run -p kamelio-net --example scanchains -- [host:port]

use kamelio_core::objects::{PublicPost, SignedObject};
use std::collections::BTreeMap;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "168.138.222.165:9393".into());
    let mut c = kamelio_net::NodeClient::connect(&addr).expect("connect");
    // 1 ページ 512 件の上限に達している限り開始キーを進めて最後まで列挙する。
    let mut keys = Vec::new();
    let mut start: Option<Vec<u8>> = None;
    let mut list_complete = false;
    let mut pages = 0usize;
    loop {
        let page = match c.list_objects_from(4, &[], start.as_deref()) {
            Ok(page) => page,
            Err(e) => {
                eprintln!("! 一覧の取得に失敗: {e:?}(走査は不完全です)");
                break;
            }
        };
        let received = page.len();
        let Some(last) = page.iter().map(|(k, _)| k).max().cloned() else {
            list_complete = true;
            break;
        };
        if let Some(s) = start.as_deref() {
            // 開始キー未満は古いノードが start を無視して返した分。
            keys.extend(page.into_iter().filter(|(k, _)| k.as_slice() >= s));
        } else {
            keys.extend(page);
        }
        pages += 1;
        if received < 512 {
            list_complete = true;
            break;
        }
        if pages >= 200 {
            eprintln!("! 一覧が大きすぎるため 102400 件で打ち切りました(走査は不完全です)");
            break;
        }
        let mut next = last;
        next.push(0);
        if start.as_deref().is_some_and(|s| next.as_slice() <= s) {
            eprintln!("! 一覧のページングが前進しません(走査は不完全です)");
            break;
        }
        start = Some(next);
    }
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    keys.dedup_by(|a, b| a.0 == b.0);
    println!("== 投稿キー総数 {}", keys.len());

    // 著者+端末でグループ化。キー連番で並べる。
    type Chains = BTreeMap<(Vec<u8>, Vec<u8>), Vec<(u64, Vec<u8>)>>;
    let mut chains: Chains = BTreeMap::new();
    for (k, _) in &keys {
        if k.len() < 56 {
            println!("短すぎるキー: {}", hex(k));
            continue;
        }
        let author = k[..32].to_vec();
        let device = k[32..40].to_vec();
        let seq = u64::from_be_bytes(k[48..56].try_into().unwrap());
        chains
            .entry((author, device))
            .or_default()
            .push((seq, k.clone()));
    }
    println!("== 連鎖(著者+端末)数 {}", chains.len());

    for ((author, device), mut entries) in chains {
        entries.sort();
        entries.dedup_by_key(|e| e.0);
        let label = format!("著者 {}… 端末 {}", hex(&author[..8]), hex(&device));
        let mut posts: Vec<(u64, PublicPost, [u8; 32])> = Vec::new();
        let mut bad_keys = Vec::new();
        let mut fetch_errors = 0usize;
        for (key_seq, k) in &entries {
            match c.get_object(4, k) {
                Ok(Some((_, b))) => match SignedObject::<PublicPost>::decode_envelope(&b) {
                    Ok(p) => {
                        let hash = kamelio_client::feed::post_hash(&b);
                        posts.push((*key_seq, p.payload, hash));
                    }
                    Err(e) => bad_keys.push(format!("キー {key_seq}: デコード不能 {e:?}")),
                },
                Ok(None) => bad_keys.push(format!("キー {key_seq}: 一覧にあるが取得できない")),
                Err(e) => {
                    fetch_errors += 1;
                    bad_keys.push(format!("キー {key_seq}: 取得エラー {e:?}"));
                }
            }
        }
        println!("\n== {label} (キー {} 件)", entries.len());
        for b in &bad_keys {
            println!("  [ごみ] {b}");
        }
        if fetch_errors > 0 {
            println!("  ! 取得エラー {fetch_errors} 件を含むためこの端末の連鎖検査は不完全です");
        }
        // 連番で並べて連鎖検査
        let mut by_seq: Vec<(u64, u64, PublicPost, [u8; 32])> = posts
            .into_iter()
            .map(|(ks, p, h)| (p.device_sequence, ks, p, h))
            .collect();
        by_seq.sort_by_key(|e| e.0);
        let mut prev: Option<(u64, [u8; 32])> = None;
        let mut first = true;
        for (seq, key_seq, p, h) in &by_seq {
            let key_ok = key_seq == seq || *key_seq == seq + 1;
            let mut notes = Vec::new();
            if !key_ok {
                notes.push(format!("キー位置不正(キー{key_seq} vs 連番{seq})"));
            }
            if let Some((pseq, phash)) = prev {
                if *seq == pseq {
                    notes.push("連番の重複(FORK 相当)".to_string());
                } else if *seq == pseq + 1 {
                    if p.previous_hash != phash {
                        notes.push(format!(
                            "prev_hash 不一致(期待 {}… 実際 {}…)→ FORK 検出で読み手停止",
                            hex(&phash[..4]),
                            hex(&p.previous_hash[..4])
                        ));
                    }
                } else {
                    notes.push(format!("連番ギャップ {pseq} → {seq}(欠落 {} 件)", seq - pseq - 1));
                }
            }
            let marker = if notes.is_empty() { "ok" } else { "***" };
            if first || !notes.is_empty() {
                println!(
                    "  [{marker}] 連番 {seq} キー {key_seq} 時刻 {} hash {}… {}",
                    p.created_at,
                    hex(&h[..4]),
                    notes.join(" / ")
                );
            }
            first = false;
            // 同じ連番が並ぶ場合は最後を引き継がない(読み手はそこで止まる)
            if prev.map(|(pseq, _)| *seq != pseq).unwrap_or(true) {
                prev = Some((*seq, *h));
            }
        }
    }
    if list_complete {
        println!("\n== 走査完了");
    } else {
        println!("\n== 走査不完全(上の警告を確認してください)");
    }
}
