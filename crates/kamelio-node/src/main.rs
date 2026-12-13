//! kamelio-node — メールボックスノードサーバー(概要書 §18)。
//!
//! 使い方: kamelio-node [listen-addr] [options]
//!   --seed host:port       起動時に接続するシードノード(複数回指定可)
//!   --advertise host:port  ピアに告知する自分の公開アドレス
//!   --gossip-interval sec  ゴシップ間隔(既定 300 秒)
//!   --onion nickname       オニオンサービスとしても公開(NAT 内から到達可能)
//!   --register-pow bits    新規メールボックス登録に計算証明を要求する(§23.5)。
//!                          推奨 20(デスクトップで 1 秒未満)。既定 0 = 要求しない
//!                          (古いクライアントは要求ありのノードに登録できない)
//!   --deny-list path       配信を拒否する公開物の一覧(運用方針 §23.4)。1 行に
//!                          アカウント ID(64 桁 16 進)か投稿キー(112 桁 16 進)。
//!                          '#' 以降はコメント。変更は 1 分以内に反映される
//!   --state path           保管内容をこのファイルに永続化する(再起動後も残る)。
//!                          ケイパビリティを含むので、本人だけが読める場所に置くこと
//!   --web-root dir         ブラウザ版の静的ファイル(`npm run build:web` の出力)を
//!                          同じポートの HTTP で配信する。`POST /rpc` は常に受ける
//!   --gateway              ブラウザ版のために他ノードへの中継(`/rpc?to=`)を許す。
//!                          中継先は公開 IP のノードに限る
//!   --gateway-private      中継先に手元のアドレスも許す(ローカル検証専用)
//!   --web-isolated         配信するブラウザ版に公式シードを使わせない(ローカル検証専用)
//!
//! ノードは暗号文の保管と受け渡しだけを行い、平文・通信相手・
//! アカウント情報を知らない(§1 の設計思想)。
//!
//! ## ピア交換(PEX)
//!
//! ノードはクライアントの告知とゴシップで他ノードのアドレスを学び、
//! list_nodes でクライアントに提供する。告知されたアドレスはまず保留し、
//! ゴシップで実際につながったものだけを一覧に載せる(偽のアドレスで
//! クライアントの探索を詰まらせない)。BitTorrent の PEX と同じく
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

/// ゴシップ 1 回の往復で接続を試みる確認済みピアの最大数。
const GOSSIP_FANOUT: usize = 8;
/// ゴシップ 1 回で確かめに行く未確認のアドレスの数(並行して確かめる)。
const VERIFY_PER_ROUND: usize = 16;

/// ピアと 1 回ゴシップする。自分のアドレスと既知の一覧を告知し、
/// 相手の一覧を持ち帰る。成否を返す。
/// ゴシップ用の接続手段。オニオンサービスとして公開しているときは Tor の
/// 分離回路を使う(clearnet で自分の .onion アドレスを告知すると、接続元の
/// IP とアドレスが結びつき、オニオンサービスの匿名性が崩れる)。
type Connector = Box<dyn Fn(&str) -> Option<kamelio_net::BoxedNodeClient> + Send + Sync>;

/// ゴシップ用の Tor 回路分離トークン(クライアント用途の回路と分ける)。
#[cfg(feature = "onion")]
const GOSSIP_ISOLATION: [u8; 32] = *b"kamelio-node-gossip-isolation!!!";
/// ブラウザ版からの `.onion` 中継用の Tor 回路分離トークン(ゴシップ回路と分ける)。
#[cfg(feature = "onion")]
const GATEWAY_ISOLATION: [u8; 32] = *b"kamelio-node-gateway-isolation!!";

fn tcp_connector(seeds: Vec<String>) -> Connector {
    Box::new(move |peer: &str| {
        // シード(運用者の明示的な指定)以外は、解決結果が外部から到達可能な IP の
        // ときだけ、その解決済み IP に接続する(他ノードが教えた名前で手元の
        // ネットワークに接続させない。検査後の名前の付け替えも効かない)。
        let target = if seeds.iter().any(|s| s == peer) {
            peer.to_string()
        } else {
            kamelio_delivery::resolve_routable(peer)?.to_string()
        };
        NodeClient::connect(&target).ok().map(|c| {
            let s: Box<dyn kamelio_net::IoStream> = Box::new(c.into_stream());
            NodeClient::over_stream(s)
        })
    })
}

fn gossip_once(
    node: &Arc<Mutex<MailboxNode>>,
    peer: &str,
    advertise: Option<&str>,
    connect: &Connector,
) -> bool {
    let mut client = match connect(peer) {
        Some(c) => c,
        None => return false,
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
        // つながったピアは確認済みとして一覧に載せ、持ち帰った一覧は未確認として保留する。
        n.peer_reachable(peer, t);
        n.announce_peers(theirs, t);
    }
    true
}

/// 配信拒否リストを読み、ノードに設定する。読めない行は無視して報告する。
/// 戻り値は反映した内容(変化の検出の基準にする)。反映できなければ None。
fn apply_deny_list(node: &Arc<Mutex<MailboxNode>>, path: &std::path::Path) -> Option<Vec<u8>> {
    let raw = match std::fs::read(path) {
        Ok(b) => b,
        // ファイルを消したら拒否リストは空(すべて解除)として扱う。
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            eprintln!("kamelio-node: cannot read deny list {}: {e}", path.display());
            return None;
        }
    };
    let body = String::from_utf8_lossy(&raw).into_owned();
    let mut prefixes = Vec::new();
    for (i, line) in body.lines().enumerate() {
        let entry = line.split('#').next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        // 16 進の数字だけ(from_str_radix は先頭の '+' を受け付けてしまうので先に確かめる)。
        let ok_len = (entry.len() == 64 || entry.len() == 112)
            && entry.bytes().all(|c| c.is_ascii_hexdigit());
        let bytes: Option<Vec<u8>> = (ok_len && entry.len() % 2 == 0)
            .then(|| {
                (0..entry.len())
                    .step_by(2)
                    .map(|j| u8::from_str_radix(entry.get(j..j + 2)?, 16).ok())
                    .collect()
            })
            .flatten();
        match bytes {
            Some(b) => prefixes.push(b),
            None => eprintln!("kamelio-node: deny list line {} ignored (expected 64 or 112 hex chars)", i + 1),
        }
    }
    let n = prefixes.len();
    let restored = match node.lock() {
        Ok(mut node) => node.set_denied_prefixes(prefixes, now()),
        Err(_) => {
            eprintln!("kamelio-node: ERROR: deny list NOT applied (node state unavailable)");
            return None;
        }
    };
    // ロックを手放した後で、戻った投稿の署名だけを上限付きで確かめる。
    kamelio_net::reindex_restored_posts(node, &restored);
    eprintln!("kamelio-node: deny list loaded ({n} entries)");
    Some(raw)
}

/// 値を取るフラグの値を読む。値が無いときだけでなく、次のトークンが
/// 別のフラグなら値とみなさずに拒否する(`--advertise --register-pow` のように
/// 安全設定のフラグを値として食い違え、黙って無効化しない)。
fn required_value(flag: &str, description: &str, args: &mut impl Iterator<Item = String>) -> String {
    match args.next() {
        Some(v) if !v.starts_with("--") => v,
        _ => {
            eprintln!("kamelio-node: {flag} requires {description}");
            std::process::exit(2);
        }
    }
}

fn main() {
    let mut listen = "127.0.0.1:9393".to_string();
    let mut seeds: Vec<String> = Vec::new();
    let mut advertise: Option<String> = None;
    let mut onion_nick: Option<String> = None;
    let mut interval: u64 = 300;
    let mut state_path: Option<std::path::PathBuf> = None;
    let mut deny_path: Option<std::path::PathBuf> = None;
    let mut register_pow: u8 = 0;
    let mut http = kamelio_net::HttpOptions::default();
    // オニオン公開時は Tor 経由に差し替える(onion 機能なしのビルドでは差し替えない)。
    #[cfg_attr(not(feature = "onion"), allow(unused_mut))]
    let mut connector: Connector = tcp_connector(Vec::new());
    #[cfg_attr(not(feature = "onion"), allow(unused_mut))]
    let mut own_onion: Option<String> = None;

    let mut args = std::env::args().skip(1);
    let mut positional_taken = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--seed" => {
                let v = required_value("--seed", "a host:port", &mut args);
                seeds.push(v);
            }
            "--advertise" => {
                advertise = Some(required_value("--advertise", "a host:port", &mut args));
            }
            "--onion" => {
                onion_nick = Some(required_value("--onion", "a nickname", &mut args));
            }
            "--register-pow" => {
                let v = required_value("--register-pow", "a number of bits (e.g. 20)", &mut args);
                match v.parse::<u8>() {
                    Ok(b) if b <= kamelio_delivery::pow::MAX_NODE_POW_BITS => register_pow = b,
                    Ok(b) => {
                        // 上限を超えるとクライアントが応じず、誰も登録できなくなる。
                        eprintln!(
                            "kamelio-node: --register-pow {b} is too large (max {})",
                            kamelio_delivery::pow::MAX_NODE_POW_BITS
                        );
                        std::process::exit(2);
                    }
                    Err(_) => {
                        eprintln!("kamelio-node: --register-pow must be a number of bits (e.g. 20)");
                        std::process::exit(2);
                    }
                }
            }
            "--deny-list" => {
                deny_path = Some(std::path::PathBuf::from(required_value(
                    "--deny-list",
                    "a file path",
                    &mut args,
                )));
            }
            "--state" => {
                // 値がないまま起動すると、保存されていると誤解したままメモリだけで動く。
                state_path = Some(std::path::PathBuf::from(required_value(
                    "--state",
                    "a file path",
                    &mut args,
                )));
            }
            "--web-root" => {
                http.web_root = Some(std::path::PathBuf::from(required_value(
                    "--web-root",
                    "a directory",
                    &mut args,
                )));
            }
            "--gateway" => http.gateway = true,
            "--web-isolated" => http.isolated = true,
            "--gateway-private" => {
                http.gateway = true;
                http.gateway_private = true;
            }
            "--gossip-interval" => {
                let v = required_value("--gossip-interval", "seconds", &mut args);
                match v.parse() {
                    Ok(n) => interval = n,
                    Err(_) => {
                        eprintln!("kamelio-node: --gossip-interval must be a number of seconds");
                        std::process::exit(2);
                    }
                }
            }
            _ if !positional_taken && !a.starts_with("--") => {
                listen = a;
                positional_taken = true;
            }
            _ => {
                // タイプミスしたフラグを黙って無視すると、--register-pow 等の安全弁が
                // 外れたまま稼働する事故になる。未知の引数は起動を拒否する。
                eprintln!("kamelio-node: unknown argument: {a}");
                std::process::exit(2);
            }
        }
    }

    eprintln!("kamelio-node: listening on {listen}");
    eprintln!("kamelio-node: v1 TCP transport - use Tor in production (overview section 10)");
    let mailbox_node = match &state_path {
        Some(p) => match kamelio_delivery::journal::open_node(p, now()) {
            Ok(n) => {
                eprintln!("kamelio-node: state persisted to {}", p.display());
                n
            }
            Err(e) => {
                // 永続化先が使えないまま起動すると、利用者は保存されていると誤解する。
                eprintln!("kamelio-node: cannot open state file {}: {e}", p.display());
                std::process::exit(1);
            }
        },
        None => MailboxNode::new(),
    };
    let mut mailbox_node = mailbox_node;
    if register_pow > 0 {
        mailbox_node.set_register_pow_bits(register_pow);
        eprintln!("kamelio-node: registration requires proof-of-work ({register_pow} bits)");
    }
    http.advertise = advertise.clone();
    if let Some(root) = &http.web_root {
        eprintln!("kamelio-node: serving the browser client from {}", root.display());
    }
    if http.gateway {
        eprintln!("kamelio-node: relaying browser requests to other nodes (/rpc?to=)");
    }
    #[cfg(feature = "onion")]
    let gateway_enabled = http.gateway;
    #[cfg(feature = "onion")]
    let onion_forwarder_slot = Arc::clone(&http.onion_forwarder);
    let server = Arc::new(NodeServer::new(mailbox_node).with_http_options(http));
    if let Some(p) = deny_path {
        // 起動時に一度読み、以後は変更を 1 分ごとに確かめて読み直す。
        let node = server.node();
        let initial = apply_deny_list(&node, &p);
        std::thread::spawn(move || {
            // 更新時刻ではなく内容で変化を見る(同じ秒の書き直しを取りこぼさない)。
            // 書きかけを読まないよう、2 回続けて同じ内容のときだけ反映する。基準は
            // 実際に反映した内容(読み直した内容ではない)。
            let mut applied = initial;
            loop {
                std::thread::sleep(Duration::from_secs(60));
                let first = std::fs::read(&p).ok().or_else(|| Some(Vec::new()));
                if first == applied {
                    continue;
                }
                std::thread::sleep(Duration::from_secs(2));
                let second = std::fs::read(&p).ok().or_else(|| Some(Vec::new()));
                if first != second {
                    continue; // まだ書き込み中。次の周期で見る
                }
                if let Some(done) = apply_deny_list(&node, &p) {
                    applied = Some(done);
                }
            }
        });
    } else {
        // 拒否リストの指定自体を外して再起動した場合は、以前の起動でジャーナルに
        // 残った隔離を配信へ戻す(指定がある場合は読み込んだ現行リストで上書きする)。
        let node = server.node();
        let restored = if let Ok(mut n) = node.lock() {
            n.set_denied_prefixes(Vec::new(), now())
        } else {
            Vec::new()
        };
        kamelio_net::reindex_restored_posts(&node, &restored);
    }
    let node = server.node();

    // シードと自分自身をピアテーブルの初期値にする。
    {
        let t = now();
        if let Ok(mut n) = node.lock() {
            let initial = seeds
                .iter()
                .cloned()
                .chain(advertise.iter().cloned());
            // 運用者の指定は確かめずに載せる(シードが手元のアドレスでもよい)。
            n.add_trusted_peers(initial, t);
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
                        // 自分の .onion アドレスは自分のピア表に入れない。入れると clearnet の
                        // 受付に来た誰にでも ListNodes で返り、ホストの IP と結びつく。
                        // アドレスは Tor 経由のゴシップ(advertise)でだけ広める。
                        if let Ok(mut n) = node_for_handler.lock() {
                            n.exclude_peer(&onion_addr);
                        }
                        if advertise.as_deref() != Some(onion_addr.as_str()) {
                            // clearnet の告知アドレスと .onion を同じゴシップで流すと、両者が
                            // 結びつく。明示的な --advertise がある場合は .onion を告知しない。
                            eprintln!(
                                "kamelio-node: note: --advertise is set, so the onion address is not announced via gossip; \
                                 pass --advertise {onion_addr} to announce it instead"
                            );
                        }
                        own_onion = Some(onion_addr);
                        // 以後のゴシップはすべて Tor の分離回路で行う(ホストの IP を出さない)。
                        let rt: &'static kamelio_tor::tor::TorRuntime = rt;
                        if gateway_enabled {
                            let fwd: kamelio_net::http::OnionForwarder =
                                Arc::new(move |peer: &str, frame: &[u8]| {
                                    use std::io::{Read, Write};
                                    let addr = kamelio_tor::addr::NodeAddr::parse(peer)
                                        .map_err(|_| ())?;
                                    if !matches!(addr, kamelio_tor::addr::NodeAddr::Onion { .. }) {
                                        return Err(());
                                    }
                                    let mut stream = rt
                                        .connect_isolated(&addr, &GATEWAY_ISOLATION)
                                        .map_err(|_| ())?;
                                    stream.write_all(frame).map_err(|_| ())?;
                                    stream.flush().map_err(|_| ())?;
                                    let mut hdr = [0u8; 4];
                                    stream.read_exact(&mut hdr).map_err(|_| ())?;
                                    let len = u32::from_be_bytes(hdr);
                                    if len > kamelio_net::protocol::MAX_FRAME_LEN {
                                        return Err(());
                                    }
                                    let mut payload = vec![0u8; len as usize];
                                    stream.read_exact(&mut payload).map_err(|_| ())?;
                                    Ok(payload)
                                });
                            if onion_forwarder_slot.set(fwd).is_ok() {
                                eprintln!(
                                    "kamelio-node: relaying browser requests to .onion nodes (/rpc?to=)"
                                );
                            }
                        }
                        connector = Box::new(move |peer: &str| {
                            // ホスト名のピアは Tor の出口で解決する(手元の DNS を使わない)。
                            let stream = match kamelio_tor::addr::NodeAddr::parse(peer) {
                                Ok(addr) => rt.connect_isolated(&addr, &GOSSIP_ISOLATION).ok()?,
                                Err(kamelio_tor::addr::AddrError::HostnameUnsupported) => {
                                    let (host, port) = peer.rsplit_once(':')?;
                                    let port: u16 = port.parse().ok()?;
                                    rt.connect_hostname_isolated(host, port, &GOSSIP_ISOLATION)
                                        .ok()?
                                }
                                Err(_) => return None,
                            };
                            let s: Box<dyn kamelio_net::IoStream> = Box::new(stream);
                            Some(NodeClient::over_stream(s))
                        });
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

    // Tor で接続できる(オニオンサービスとして公開した)ノードだけが .onion を確かめられる。
    // 確かめられないノードは未確認の .onion を一覧の後ろに少しだけ載せて伝える。
    let tor_capable = own_onion.is_some();
    if let Ok(mut n) = node.lock() {
        n.set_list_unverified_onions(!tor_capable);
    }

    // ゴシップスレッド: 確認済みのピアを順に巡回してアドレスを交換し、未確認のアドレスを
    // 並行して確かめる。確認済みのピアは一時障害で外さないよう、続けて 6 回つながらない
    // ときだけ外す(未確認のものは 2 回)。
    {
        let node = Arc::clone(&node);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(interval.max(10)));
            // 自分自身は除く。シード以外で手元のネットワークを指すアドレスにも
            // 接続しない(他ノードが教えたアドレスで内部ネットワークを探らせない)。
            // Tor を使えないノードは .onion に行かない(失敗として数えて外さない)。
            let usable = |p: &str| {
                advertise.as_deref() != Some(p)
                    && own_onion.as_deref() != Some(p)
                    && (seeds.iter().any(|s| s == p) || kamelio_delivery::routable_discovered_addr(p))
                    && (tor_capable || !p.to_ascii_lowercase().contains(".onion:"))
            };
            let (verified, pending) = match node.lock() {
                Ok(n) => n.gossip_targets(GOSSIP_FANOUT, VERIFY_PER_ROUND, usable),
                Err(_) => continue,
            };
            let check = |peer: &String| {
                if !gossip_once(&node, peer, advertise.as_deref(), &connector) {
                    if let Ok(mut n) = node.lock() {
                        n.peer_unreachable(peer, now());
                    }
                }
            };
            for peer in &verified {
                check(peer);
            }
            std::thread::scope(|s| {
                for peer in &pending {
                    let check = &check;
                    // 生成に失敗しても panic しない(その回は確かめない)。
                    let _ = std::thread::Builder::new().spawn_scoped(s, move || check(peer));
                }
            });
        });
    }

    if let Err(e) = server.serve(&listen) {
        eprintln!("kamelio-node: error: {e}");
        std::process::exit(1);
    }
}
