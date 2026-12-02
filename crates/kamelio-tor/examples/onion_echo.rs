//! onion_echo — オニオンサービスのホスト→接続の E2E 検証(実 Tor 網)。
//! 使い方: cargo run -p kamelio-tor --features arti --example onion_echo
//!
//! オニオンサービスを立ててエコーサーバをホストし、同じ Tor クライアントから
//! .onion アドレスへ接続して往復を確認する。実ネットワークが必要で、
//! ブートストラップと公開に数分かかることがある。

#[cfg(feature = "arti")]
fn main() {
    use kamelio_tor::addr::NodeAddr;
    use kamelio_tor::tor::TorRuntime;
    use std::io::{Read, Write};

    eprintln!("bootstrapping tor (数十秒かかります)...");
    let rt = TorRuntime::bootstrap().expect("bootstrap");
    let rt: &'static _ = Box::leak(Box::new(rt));

    eprintln!("launching onion service...");
    let addr = rt
        .launch_onion_service("kamelio-echo-test", |mut stream| {
            // エコー: 読んだものをそのまま返す。
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf) {
                let _ = stream.write_all(&buf[..n]);
                let _ = stream.flush();
            }
        })
        .expect("launch");
    eprintln!("onion service live at: {addr}");

    // ディスクリプタが HSDir に浸透するまで時間がかかる(数十秒〜数分)。
    // リトライで確認する。
    let target = format!("{addr}:9393");
    let node_addr = NodeAddr::parse(&target).expect("parse");
    let mut last_err = String::new();
    let mut ok = false;
    for attempt in 1..=10 {
        eprintln!("connect attempt {attempt}/10...");
        match rt.connect(&node_addr) {
            Ok(mut conn) => {
                conn.write_all(b"ping-kamelio").expect("write");
                conn.flush().expect("flush");
                let mut buf = [0u8; 64];
                let n = conn.read(&mut buf).expect("read");
                assert_eq!(&buf[..n], b"ping-kamelio", "echo mismatch");
                ok = true;
                break;
            }
            Err(e) => {
                last_err = format!("{e}");
                std::thread::sleep(std::time::Duration::from_secs(20));
            }
        }
    }
    if !ok {
        panic!("connect failed after retries: {last_err}");
    }
    eprintln!("SUCCESS: onion service roundtrip verified");
}

#[cfg(not(feature = "arti"))]
fn main() {
    eprintln!("built without arti feature");
}
