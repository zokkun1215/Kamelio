//! readposts — 「みんなの投稿」の最近の投稿を時刻つきで表示する(読み取りだけ)。
//! 使い方: cargo run -p kamelio-net --example readposts -- [host:port] [件数]

use kamelio_core::objects::{PublicPost, SignedObject};
use kamelio_net::protocol::objkind;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// unix 秒を簡易な UTC 表示にする(ツール用途なので依存は増やさない)。
fn utc(t: u64) -> String {
    let days = (t / 86400) as i64;
    let secs = t % 86400;
    // civil-from-days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}Z", secs / 3600, (secs / 60) % 60)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let addr = args.next().unwrap_or_else(|| "168.138.222.165:9393".into());
    let limit: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(30);
    let mut c = kamelio_net::NodeClient::connect(&addr).expect("connect");
    // 「みんなの投稿」は新しい順のページを before で辿る。表示件数まで集める。
    let mut keys = Vec::new();
    let mut before: Option<(u64, Vec<u8>)> = None;
    let mut list_error = None;
    loop {
        let page = match c.list_recent(before.clone()) {
            Ok(page) => page,
            Err(e) => {
                list_error = Some(e);
                break;
            }
        };
        if page.is_empty() {
            break;
        }
        let last = page.last().cloned().expect("non-empty");
        let page_len = page.len();
        let progressed = before.as_ref().is_none_or(|(_, k)| last.0 < *k);
        keys.extend(page);
        if keys.len() >= limit || page_len < 50 {
            break;
        }
        if !progressed {
            eprintln!("! 一覧のページングが前進しません(取得は不完全です)");
            break;
        }
        before = Some((last.1, last.0));
        if keys.len() > 1000 {
            eprintln!("! 一覧が大きすぎるため 1000 件で打ち切りました(取得は不完全です)");
            break;
        }
    }
    if let Some(e) = list_error {
        eprintln!("! みんなの投稿の取得に失敗: {e:?}(取得は不完全です)");
    }
    println!("== みんなの投稿 {} 件", keys.len());
    let mut posts: Vec<(u64, PublicPost)> = Vec::new();
    for (k, _) in &keys {
        match c.get_object(objkind::POST, k) {
            Ok(Some((_v, b))) => match SignedObject::<PublicPost>::decode_envelope(&b) {
                Ok(p) => posts.push((p.payload.created_at, p.payload)),
                Err(_) => eprintln!("! 投稿をデコードできません: {}…", hex(&k[..k.len().min(12)])),
            },
            Ok(None) => eprintln!("! 一覧にある投稿を取得できません: {}…", hex(&k[..k.len().min(12)])),
            Err(e) => {
                eprintln!("! 投稿の取得エラー: {e:?}(取得は不完全です)");
                break;
            }
        }
    }
    posts.sort_by_key(|p| std::cmp::Reverse(p.0));
    for (t, p) in posts.iter().take(limit) {
        let text: String = p
            .content
            .chars()
            .take(300)
            .map(|c| if c == '\n' { '/' } else if c.is_control() { '?' } else { c })
            .collect();
        println!(
            "[{}] {}… dev {} seq{} vis={} cw={:?}\n  {}",
            utc(*t),
            hex(&p.author_id[..6]),
            hex(&p.device_id[..4]),
            p.device_sequence,
            p.visibility,
            p.cw,
            text
        );
    }
}
