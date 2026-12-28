//! inspectposts — あるアカウントの投稿がノードの「みんなの投稿」に載る条件を満たすかを
//! 表示する(読み取りだけ)。
//! 使い方: cargo run -p kamelio-net --example inspectposts -- host:port <アカウント ID(16 進)> [手元のノード]
//!
//! 調べるノードには何も書き込まない。3 つ目の引数に手元の検証用ノードを渡すと、同じ中身を
//! そこに置いて掲載されるかを確かめる(公式ノードを渡さないこと)。環境変数 ONLY_CHECK を
//! 付けると件数だけを表示する。

use kamelio_core::objects::{PublicPost, SignedObject};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn safe_text(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn parse_account_hex(s: &str) -> Vec<u8> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        eprintln!("error: アカウント ID は 64 桁の 16 進で指定してください");
        std::process::exit(2);
    }
    (0..32)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("validated hex"))
        .collect()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let addr = args.next().unwrap_or_else(|| "127.0.0.1:9393".into());
    let Some(acc_hex) = args.next() else {
        eprintln!("usage: inspectposts <host:port> <64桁hexアカウントID> [手元の検証ノード]");
        std::process::exit(2);
    };
    let acc_hex = acc_hex.to_ascii_lowercase();
    let acc = parse_account_hex(&acc_hex);
    let mut c = kamelio_net::NodeClient::connect(&addr).expect("connect");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    if let Ok((_, exp)) = c.challenge() {
        println!("== 時計: チャレンジ期限 {exp} / 手元 {now} / 差 {}", exp as i64 - now as i64);
    }
    println!("== みんなの投稿の一覧");
    for (k, t) in c.list_recent(None).unwrap_or_default() {
        if k.len() != 56 {
            println!("  (不正な投稿キー長: {} バイト)", k.len());
            continue;
        }
        println!("  {} 著者 {}… 時刻 {}", hex(&k[32..48]), hex(&k[..8]), t);
    }
    if std::env::var("ONLY_CHECK").is_ok() {
        println!("root {:?} devs {:?} posts {}", c.get_object(5, &acc).ok().flatten().map(|x| x.0), c.get_object(2, &acc).ok().flatten().map(|x| x.0), c.list_objects(4, &acc).map(|x| x.len()).unwrap_or(0));
        println!("recent {}", c.list_recent(None).map(|x| x.len()).unwrap_or(0));
        return;
    }
    let root = c.get_object(5, &acc).ok().flatten();
    let devs = c.get_object(2, &acc).ok().flatten();
    println!("== アカウント {}…", &acc_hex[..16.min(acc_hex.len())]);
    println!("  ルート鍵: {}", if root.is_some() { "あり" } else { "なし" });
    match &devs {
        Some((_, d)) => match SignedObject::<kamelio_core::objects::DeviceList>::decode_envelope(d) {
            Ok(l) => {
                println!(
                    "  端末リスト: {} 台、期限まで {} 時間",
                    l.payload.devices.len(),
                    (l.payload.expires_at as i64 - now as i64) / 3600
                );
                for d in &l.payload.devices {
                    println!("    端末 {}", hex(&d.device_id));
                }
            }
            Err(e) => println!("  端末リスト: 読めない({e:?})"),
        },
        None => println!("  端末リスト: なし"),
    }
    let keys = c.list_objects(4, &acc).unwrap_or_default();
    // 3 つ目の引数があれば、同じ中身を手元のノードに置いて、そこでの掲載を確かめる。
    if let Some(local) = args.next() {
        if local == addr {
            eprintln!("error: 検証先に調べるノード自身は指定できません(読み取り専用ツールが書き込みます)");
            std::process::exit(2);
        }
        let mut l = kamelio_net::NodeClient::connect(&local).expect("local");
        let exp = now + 86400;
        if let Some((v, b)) = &root {
            println!("local root: {:?}", l.put_object(5, &acc, *v, b, exp));
            println!("local root again: {:?}", l.put_object(5, &acc, *v + 100, b, exp + 100));
        }
        if let Some((v, b)) = &devs { println!("local devs: {:?}", l.put_object(2, &acc, *v, b, exp)); }
        for (k, _) in &keys {
            if let Ok(Some((v, b))) = c.get_object(4, k) {
                println!("local post: {:?}", l.put_object(4, k, v, &b, exp));
            }
        }
        println!("local recent: {} 件", l.list_recent(None).map(|x| x.len()).unwrap_or(0));
    }
    println!("== 投稿 {} 件", keys.len());
    for (k, _) in keys {
        if k.len() != 56 {
            println!("  (不正な投稿キー長: {} バイト)", k.len());
            continue;
        }
        let Ok(Some((_, b))) = c.get_object(4, &k) else {
            println!("  {}: 取得できない", hex(&k[32..]));
            continue;
        };
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&k[48..56]);
        let seq = u64::from_be_bytes(seq_bytes);
        let listed = match (&root, &devs) {
            (Some((_, r)), Some((_, d))) => {
                kamelio_delivery::recent::verify_listed(&k, &b, r, d, now).is_some()
            }
            _ => false,
        };
        match SignedObject::<PublicPost>::decode_envelope(&b) {
            Ok(p) => println!(
                "  端末 {} 連番 {} / 時刻 {} / {} / 検証 {} / 参照 {:?} / {:?}",
                hex(&k[32..40]),
                seq,
                p.payload.created_at,
                p.payload.visibility,
                if listed { "OK" } else { "NG" },
                p.payload.attachment_refs.iter().map(|r| r.chars().take(12).collect::<String>()).collect::<Vec<_>>(),
                safe_text(&p.payload.content, 20),
            ),
            Err(e) => println!("  連番 {seq}: 読めない({e:?})"),
        }
    }
}
