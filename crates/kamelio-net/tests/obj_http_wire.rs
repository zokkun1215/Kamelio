//! GET /obj/<sha256> の配信を、実際のソケット越しに検証する。
//! (ユニットテストはルーティングの内側を見るので、ここでは 1 つのポートで
//! バイナリプロトコルと HTTP を判別する経路ごと確かめる)

use kamelio_delivery::MailboxNode;
use kamelio_net::server::NodeServer;
use kamelio_net::{HttpOptions, NodeClient};
use std::io::{Read, Write};

fn start_server() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);
    let server = NodeServer::new(MailboxNode::new()).with_http_options(HttpOptions {
        gateway: true,
        gateway_private: true,
        ..HttpOptions::default()
    });
    let server_addr = addr.clone();
    std::thread::spawn(move || {
        let _ = server.serve(&server_addr);
    });
    for _ in 0..50 {
        if std::net::TcpStream::connect(&addr).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    addr
}

fn http_get(addr: &str, path: &str) -> (u16, String, Vec<u8>) {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    write!(stream, "GET {path} HTTP/1.0\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    // ヘッダと本体の境(空行)で分ける。
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..split]).to_string();
    (status, head, buf[split..].to_vec())
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn put_then_get_object_over_http() {
    let addr = start_server();
    // バイナリプロトコルでオブジェクトを置く(同じポートの判別経路を両方使う)。
    let content: Vec<u8> = (0..80_000u32).map(|i| (i * 31 + 7) as u8).collect();
    let key = kamelio_crypto::hash::sha256(&content);
    let mut client = NodeClient::connect(&addr).unwrap();
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    client
        .put_object(kamelio_net::protocol::objkind::ATTACHMENT, &key, 1, &content, expiry)
        .unwrap();

    // HTTP で取り出す: 内容は置いたものと一致し、不変キャッシュのヘッダが付く。
    let (status, head, body) = http_get(&addr, &format!("/obj/{}", hex(&key)));
    assert_eq!(status, 200, "head: {head}");
    assert_eq!(body, content, "配信されたバイト列は保管したものと一致するはず");
    assert!(head.contains("immutable"), "Cache-Control: {head}");
    assert!(head.to_lowercase().contains("application/octet-stream"), "content type: {head}");

    // 無いキーは 404(キャッシュさせない)。
    let missing = [9u8; 32];
    let (status, head, _) = http_get(&addr, &format!("/obj/{}", hex(&missing)));
    assert_eq!(status, 404);
    assert!(head.contains("no-store"), "404 はキャッシュさせない: {head}");

    // node.json は objget を告知する(ブラウザの機能検出と同じ見方)。
    let (status, _, body) = http_get(&addr, "/kamelio-node.json");
    assert_eq!(status, 200);
    let json = String::from_utf8(body).unwrap();
    assert!(json.contains("\"objget\":true"), "{json}");
    assert!(json.contains("\"gateway\":true"), "{json}");

    // バイナリプロトコルが同じポートで引き続き動く(HTTP に食われない)。
    let mut again = NodeClient::connect(&addr).unwrap();
    assert!(again.list_nodes().is_ok());
}
