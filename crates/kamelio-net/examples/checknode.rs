//! checknode — ノードが応答するか、どの機能に対応しているかを表示する(読み取りだけ)。
//! 使い方: cargo run -p kamelio-net --example checknode -- host:port
//!
//! 公式ノードの更新後に、新しい版が動いているかを手元から確かめるのに使う。
//! 何も書き込まない(ピア一覧と「みんなの投稿」の一覧を読むだけ)。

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
    match client.list_recent(None) {
        Ok(keys) => println!("みんなの投稿: 対応({} 件)", keys.len()),
        Err(kamelio_net::client::NetError::NodeError(e)) => {
            println!("みんなの投稿: 未対応(古い版です: {e})");
            ok = false;
        }
        Err(e) => {
            println!("みんなの投稿: 確認できません({e})");
            ok = false;
        }
    }
    if !ok {
        std::process::exit(1);
    }
}
