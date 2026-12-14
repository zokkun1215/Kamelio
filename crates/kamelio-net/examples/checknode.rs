//! checknode — ノードが応答するか、どの機能に対応しているかを表示する(読み取りだけ)。
//! 使い方: cargo run -p kamelio-net --example checknode -- host:port
//!
//! 公式ノードの更新後に、新しい版が動いているかを手元から確かめるのに使う。
//! 何も書き込まない(ピア一覧・「みんなの投稿」の一覧と検索・反応の数を読むだけ)。

use kamelio_net::client::{NetError, NetResult};

fn connect(addr: &str) -> NetResult<kamelio_net::NodeClient> {
    kamelio_net::NodeClient::connect(addr)
}

/// 対応状況を表示する。戻り値は対応していたか。
fn report(name: &str, r: NetResult<usize>) -> bool {
    match r {
        Ok(n) => {
            println!("{name}: 対応({n} 件)");
            true
        }
        Err(NetError::NodeError(e)) => {
            println!("{name}: 未対応(古い版です: {e})");
            false
        }
        Err(e) => {
            println!("{name}: 確認できません({e})");
            false
        }
    }
}

fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:9393".into());
    let mut client = match kamelio_net::NodeClient::connect(&addr) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("接続できません: {e}");
            std::process::exit(1);
        }
    };
    let mut ok = true;
    match client.list_nodes() {
        Ok(addrs) => println!("応答: OK(ピア {} 件)", addrs.len()),
        Err(e) => {
            println!("応答: 失敗({e})");
            ok = false;
        }
    }
    // 「みんなの投稿」(2026-12-07 の版から)。古い版は malformed-request を返す。
    let recent = client.list_recent(None);
    let sample: Vec<Vec<u8>> = recent
        .as_ref()
        .map(|keys| keys.iter().take(4).map(|(k, _)| k.clone()).collect())
        .unwrap_or_default();
    ok &= report("みんなの投稿", recent.map(|k| k.len()));
    // 本文検索と反応の数(同じ日の後の版から)。未対応のノードは接続を閉じることがあるので
    // 問い合わせごとに接続し直す。
    ok &= report("みんなの投稿の検索", connect(&addr).and_then(|mut c| c.search_recent("a", None)).map(|k| k.len()));
    ok &= report("反応の数", connect(&addr).and_then(|mut c| c.reaction_counts(&sample)).map(|k| k.len()));
    // GET 配信(2026-12 の版から)。ブラウザ版と同じく node.json の objget を見る。
    ok &= report_objget(&addr);
    if !ok {
        std::process::exit(1);
    }
}

/// HTTP の受け口で `GET /kamelio-node.json` を読み、`"objget":true` があるか確かめる。
/// (ノードは 1 つのポートでバイナリプロトコルと HTTP を判別して受け付ける。
/// 依存を増やさないよう素の TCP で 1 回だけ読む)
fn report_objget(addr: &str) -> bool {
    use std::io::{Read, Write};
    let probe = (|| -> Option<String> {
        let sa: std::net::SocketAddr = addr.parse().ok()?;
        let mut stream = std::net::TcpStream::connect_timeout(&sa, std::time::Duration::from_secs(10)).ok()?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .ok()?;
        stream
            .write_all(b"GET /kamelio-node.json HTTP/1.0\r\nHost: x\r\nConnection: close\r\n\r\n")
            .ok()?;
        let mut buf = Vec::new();
        stream.take(64 * 1024).read_to_end(&mut buf).ok()?;
        String::from_utf8(buf).ok()
    })();
    match probe {
        Some(text) => {
            let ok200 = text.starts_with("HTTP/1.") && text.split_whitespace().nth(1) == Some("200");
            if ok200 && text.contains("\"objget\":true") {
                println!("GET 配信(/obj/): 対応");
                true
            } else if ok200 {
                println!("GET 配信(/obj/): 未対応(古い版です)");
                false
            } else {
                println!("GET 配信(/obj/): 確認できません(HTTP の応答がありません)");
                false
            }
        }
        None => {
            println!("GET 配信(/obj/): 確認できません(HTTP で読めませんでした)");
            false
        }
    }
}
