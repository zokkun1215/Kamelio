//! kamelio-node — メールボックスノードサーバー(概要書 §18)。
//!
//! 使い方: kamelio-node [listen-addr]   (既定: 127.0.0.1:9393)
//!
//! ノードは暗号文の保管と受け渡しだけを行い、平文・通信相手・
//! アカウント情報を知らない(§1 の設計思想)。
//!
//! 注意: これは v1 の TCP トランスポート実装であり、ネットワーク層の
//! メタデータ(IP アドレス)は保護されない。本番運用では概要書 §10 に
//! 従い Tor 経由で提供すること。

use kamelio_delivery::MailboxNode;
use kamelio_net::NodeServer;

fn main() {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:9393".to_string());
    eprintln!("kamelio-node: listening on {addr}");
    eprintln!("kamelio-node: v1 TCP transport - use Tor in production (overview section 10)");
    let server = NodeServer::new(MailboxNode::new());
    if let Err(e) = server.serve(&addr) {
        eprintln!("kamelio-node: error: {e}");
        std::process::exit(1);
    }
}
