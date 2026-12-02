//! kamelio-node — メールボックスノードサーバー(概要書 §18)。
//!
//! 使い方: kamelio-node [listen-addr] [options]
//!   --seed host:port       起動時に接続するシードノード(複数回指定可)
//!   --advertise host:port  ピアに告知する自分の公開アドレス
//!   --gossip-interval sec  ゴシップ間隔(既定 300 秒)
//!   --onion nickname       オニオンサービスとしても公開(NAT 内から到達可能)
//!
//! ノードは暗号文の保管と受け渡しだけを行い、平文・通信相手・
//! アカウント情報を知らない(§1 の設計思想)。
//!
//! ## ピア交換(PEX)
//!
//! ノードはクライアントの告知とゴシップで他ノードのアドレスを学び、
//! list_nodes でクライアントに提供する。BitTorrent の PEX と同じく
//! 内容はベストエフォート(可用性レベル)であり、オブジェクトの真正性は
//! すべてクライアント側の暗号検証で閉じる設計。起動時にシードが
//! いなければ、クライアント経由の告知で徐々に学習する。
//!
//! 注意: これは v1 の TCP トランスポート実装であり、ネットワーク層の
//! メタデータ(IP アドレス)は保護されない。本番運用では概要書 §10 に
//! 従い Tor 経由で提供すること。

use kamelio_delivery::MailboxNode;
use kamelio_net::{NodeClient, NodeServer};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// ゴシップ 1 回の往復で接続を試みるピアの最大数。
const GOSSIP_FANOUT: usize = 8;

/// ピアと 1 回ゴシップする。自分のアドレスと既知の一覧を告知し、
/// 相手の一覧を持ち帰る。成否を返す。
fn gossip_once(node: &Arc<Mutex<MailboxNode>>, peer: &str, advertise: Option<&str>) -> bool {
    let mut client = match NodeClient::connect(peer) {
        Ok(c) => c,
        Err(_) => return false,
    };
    // 告知セット: 自分自身 + 現在知っているピア(新しい順に絞る)。
    let mut announce: Vec<String> = Vec::new();
    if let Some(me) = advertise {
        announce.push(me.to_string());
    }
    {
        if let Ok(n) = node.lock() {
            for a in n.list_peers().into_iter().take(32) {
                if a != peer && !announce.contains(&a) {
                    announce.push(a);
                }
            }
        }
    }
    if client.announce_nodes(&announce).is_err() {
        return false;
    }
    let theirs = match client.list_nodes() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let t = now();
    if let Ok(mut n) = node.lock() {
        // 成功したピアは時刻を更新(追い出しを遅らせる)、持ち帰った一覧を取り込む。
        n.announce_peers(std::iter::once(peer.to_string()).chain(theirs), t);
    }
    true
}

fn main() {
    let mut listen = "127.0.0.1:9393".to_string();
    let mut seeds: Vec<String> = Vec::new();
    let mut advertise: Option<String> = None;
    let mut onion_nick: Option<String> = None;
    let mut interval: u64 = 300;

    let mut args = std::env::args().skip(1);
    let mut positional_taken = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--seed" => {
                if let Some(v) = args.next() {
                    seeds.push(v);
                }
            }
            "--advertise" => advertise = args.next(),
            "--onion" => {
                if let Some(v) = args.next() {
                    onion_nick = Some(v);
                }
            }
            "--gossip-interval" => {
                if let Some(v) = args.next() {
                    if let Ok(n) = v.parse() {
                        interval = n;
                    }
                }
            }
            _ if !positional_taken && !a.starts_with("--") => {
                listen = a;
                positional_taken = true;
            }
            _ => {}
        }
    }

    eprintln!("kamelio-node: listening on {listen}");
    eprintln!("kamelio-node: v1 TCP transport - use Tor in production (overview section 10)");
    let server = Arc::new(NodeServer::new(MailboxNode::new()));
    let node = server.node();

    // シードと自分自身をピアテーブルの初期値にする。
    {
        let t = now();
        if let Ok(mut n) = node.lock() {
            let initial = seeds
                .iter()
                .cloned()
                .chain(advertise.iter().cloned());
            n.announce_peers(initial, t);
        }
    }

    // オニオンサービスとしての公開(NAT 内からのノード化)。
    // 得られた .onion アドレスはピアテーブルに入れて伝播させる。
    #[cfg(feature = "onion")]
    if let Some(nick) = onion_nick {
        let node_for_handler = Arc::clone(&node);
        let server2 = Arc::clone(&server);
        match kamelio_tor::tor::TorRuntime::bootstrap() {
            Ok(rt) => {
                // アドレス確定後にピアテーブルへ登録する必要があるため、
                // 起動はブロックして行う(初回は Tor のブートストラップで数十秒)。
                let rt = Box::leak(Box::new(rt));
                match rt.launch_onion_service(&nick, move |stream| {
                    let _ = server2.handle_stream(kamelio_net::NoTimeout(stream));
                }) {
                    Ok(addr) => {
                        let onion_addr = format!("{addr}:9393");
                        eprintln!("kamelio-node: onion service at {onion_addr}");
                        // advertise に指定がなければオニオンアドレスを公開アドレスにする。
                        let effective = advertise.clone().unwrap_or_else(|| onion_addr.clone());
                        advertise = Some(effective);
                        let t = now();
                        if let Ok(mut n) = node_for_handler.lock() {
                            n.announce_peers(std::iter::once(onion_addr), t);
                        }
                    }
                    Err(e) => eprintln!("kamelio-node: onion service failed: {e}"),
                }
            }
            Err(e) => eprintln!("kamelio-node: tor bootstrap failed: {e}"),
        }
    }
    #[cfg(not(feature = "onion"))]
    if onion_nick.is_some() {
        eprintln!("kamelio-node: built without onion support (feature 'onion')");
    }

    // ゴシップスレッド: 既知ピアに散発的に接続し、アドレスを交換する。
    // 到達不能ピアは即座には除去しない(一時障害がありうる)。時刻が
    // 更新されないまま古くなったものは、テーブルが満杯のときに追い出される。
    {
        let node = Arc::clone(&node);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(interval.max(10)));
            let peers = {
                match node.lock() {
                    Ok(n) => n.list_peers(),
                    Err(_) => continue,
                }
            };
            // 先頭(新しい順)から fanout 件。単純だが、成功で時刻が
            // 更新されるため自然にローテーションする。
            for peer in peers.into_iter().take(GOSSIP_FANOUT) {
                if Some(&peer) == advertise.as_ref() {
                    continue;
                }
                gossip_once(&node, &peer, advertise.as_deref());
            }
        });
    }

    if let Err(e) = server.serve(&listen) {
        eprintln!("kamelio-node: error: {e}");
        std::process::exit(1);
    }
}
