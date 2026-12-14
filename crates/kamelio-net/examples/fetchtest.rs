// 「みんなの投稿」のキーが返るだけでなく、オブジェクト本体が取得できるか確かめる。
use kamelio_net::protocol::objkind;

fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "168.138.222.165:9393".into());
    let mut client = match kamelio_net::NodeClient::connect(&addr) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("接続できません: {e}");
            std::process::exit(1);
        }
    };
    let keys: Vec<Vec<u8>> = match client.list_recent(None) {
        Ok(k) => k.into_iter().map(|(k, _)| k).collect(),
        Err(e) => {
            eprintln!("list_recent 失敗: {e}");
            std::process::exit(1);
        }
    };
    println!("keys: {} 件", keys.len());
    let mut got = 0usize;
    let mut missing = 0usize;
    for key in &keys {
        match client.get_object(objkind::POST, key) {
            Ok(Some((_v, obj))) => {
                got += 1;
                if got == 1 {
                    println!("最初のオブジェクト: {} バイト", obj.len());
                }
            }
            Ok(None) => missing += 1,
            Err(e) => {
                missing += 1;
                println!("get_object error: {e}");
            }
        }
    }
    println!("取得できた: {got} / 無い: {missing}");
}
