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
    let keys = c.list_recent(None).unwrap_or_default();
    println!("== みんなの投稿 {} 件", keys.len());
    let mut posts: Vec<(u64, PublicPost)> = Vec::new();
    for (k, _) in &keys {
        if let Ok(Some((_v, b))) = c.get_object(objkind::POST, k) {
            if let Ok(p) = SignedObject::<PublicPost>::decode_envelope(&b) {
                posts.push((p.payload.created_at, p.payload));
            }
        }
    }
    posts.sort_by_key(|p| std::cmp::Reverse(p.0));
    for (t, p) in posts.iter().take(limit) {
        let text: String = p.content.chars().take(300).collect();
        let text = text.replace('\n', " / ");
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
