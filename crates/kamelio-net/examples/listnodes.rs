//! listnodes — ノードのピア一覧を表示する簡易ツール(検証用)。
//! 使い方: cargo run -p kamelio-net --example listnodes -- host:port

fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:9393".into());
    let mut client = match kamelio_net::NodeClient::connect(&addr) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("connect failed: {e}");
            std::process::exit(1);
        }
    };
    match client.list_nodes() {
        Ok(addrs) => {
            println!("{} peers", addrs.len());
            for a in addrs {
                println!("{a}");
            }
        }
        Err(e) => {
            eprintln!("list failed: {e}");
            std::process::exit(1);
        }
    }
}
