//! kamelio-node — メールボックスノードサーバー(概要書 §18)。
//!
//! 使い方: kamelio-node [listen-addr] [options]
//!   --seed host:port       起動時に接続するシードノード(複数回指定可)
//!   --advertise host:port  ピアに告知する自分の公開アドレス
//!   --operator hex64       ノード運営者のアカウント ID(64 桁 16 進、任意)。
//!                          /kamelio-node.json に載せ、運営者プロフィールの
//!                          operator_nodes と --advertise が一致したときバッジが付く
//!   --gossip-interval sec  ゴシップ間隔(既定 300 秒)
//!   --register-pow bits    新規メールボックス登録に計算証明を要求する(§23.5)。
//!                          推奨 20(デスクトップで 1 秒未満)。既定 0 = 要求しない
//!                          (古いクライアントは要求ありのノードに登録できない)
//!   --deny-list path       配信を拒否する公開物の一覧(運用方針 §23.4)。1 行に
//!                          `account:<64桁16進>`(アカウントのキー接頭辞)、
//!                          `post_id:<64桁16進>`(投稿本文の post_id。ミラーにも効く)、
//!                          `post_key:<112桁16進>`(投稿キーの接頭辞)。
//!                          後方互換で接頭辞なしの 64 桁は account、112 桁は post_key。
//!                          '#' 以降はコメント。変更は 1 分以内に反映される
//!   --state path           保管内容をこのファイルに永続化する(再起動後も残る)。
//!                          ケイパビリティを含むので、本人だけが読める場所に置くこと
//!   --web-root dir         ブラウザ版の静的ファイル(`npm run build:web` の出力)を
//!                          同じポートの HTTP で配信する。`POST /rpc` は常に受ける
//!   --gateway              ブラウザ版のために他ノードへの中継(`/rpc?to=`)を許す。
//!                          中継先は公開 IP のノードに限る
//!   --gateway-private      中継先に手元のアドレスも許す(ローカル検証専用)
//!   --web-isolated         配信するブラウザ版に公式シードを使わせない(ローカル検証専用)
//!   --node-info path       ノード個別情報(運営規約の別紙)の JSON ファイル。
//!                          内容を `/kamelio-node.json` の `operatorInfo` に載せる
//!   --admin addr           ローカル管理 GUI(モデレーション・ノード個別情報)。
//!                          ループバックアドレスのみ(例: 127.0.0.1:9494)。遠隔からは SSH 転送で使う
//!   --space-ws-url url     音声スペース(LiveKit)の公開 WebSocket URL(wss://...)
//!   --space-api-key key    LiveKit の API キー
//!   --space-api-secret secret  LiveKit の API シークレット
//!                          (3 つを同時に指定したときだけ音声スペースが有効になる)
//!   --version, -V          バージョンを表示して終了
//!   --verify-minisig <file> <sig-file> [--pubkey key]  署名を検証して終了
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
//! 注意: これは v1 の clearnet TCP トランスポート実装であり、ネットワーク層の
//! メタデータ(IP アドレス)は保護されない。onion(Tor)公開は廃止した(2026-12)。

mod admin;
mod minisig;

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

/// ピアと 1 回ゴシップするための接続手段(clearnet TCP)。
type Connector = Box<dyn Fn(&str) -> Option<kamelio_net::BoxedNodeClient> + Send + Sync>;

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

/// 拒否リストの対象種別。キー接頭辞(account / post_key)と post_id は別名空間
/// (post_id は投稿者が任意に選べるので、32 バイトの生値をアカウント接頭辞に混ぜない)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DenyKind {
    Account,
    PostId,
    PostKey,
}

impl DenyKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            DenyKind::Account => "account",
            DenyKind::PostId => "post_id",
            DenyKind::PostKey => "post_key",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DenyTarget {
    pub(crate) kind: DenyKind,
    pub(crate) bytes: Vec<u8>,
}

impl DenyTarget {
    /// 管理画面・ファイルで使う明示的な表記(`kind:hex`)。
    pub(crate) fn canonical(&self) -> String {
        let hex: String = self.bytes.iter().map(|b| format!("{b:02x}")).collect();
        format!("{}:{hex}", self.kind.as_str())
    }
}

fn decode_hex_exact(s: &str, len: usize) -> Option<Vec<u8>> {
    let t = s.trim().to_ascii_lowercase();
    if t.len() != len * 2 || !t.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..t.len())
        .step_by(2)
        .map(|j| u8::from_str_radix(t.get(j..j + 2)?, 16).ok())
        .collect()
}

/// 拒否リスト 1 行(コメント・空白除去後)を解釈する。
///
/// 明示形式: `account:<64hex>`(アカウントのキー接頭辞)、
/// `post_id:<64hex>`(本文の post_id。保存位置が違うミラーにも効く)、
/// `post_key:<112hex>`(投稿キーの接頭辞)。空白区切り(`account <hex>`)も受け付ける。
/// 後方互換のため、接頭辞の無い 64 桁 16 進は account、112 桁は post_key として扱う。
pub(crate) fn parse_deny_target(entry: &str) -> Option<DenyTarget> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    // 接頭辞は ':' または空白で区切る。
    let (prefix, rest) = if let Some((a, b)) = entry.split_once(':') {
        (Some(a.trim()), b.trim())
    } else if let Some((a, b)) = entry.split_once(char::is_whitespace) {
        (Some(a.trim()), b.trim())
    } else {
        (None, entry)
    };
    match prefix.map(|p| p.to_ascii_lowercase()).as_deref() {
        Some("account") => decode_hex_exact(rest, 32).map(|bytes| DenyTarget {
            kind: DenyKind::Account,
            bytes,
        }),
        Some("post_id" | "post-id" | "postid" | "post") => {
            if let Some(bytes) = decode_hex_exact(rest, 32) {
                Some(DenyTarget {
                    kind: DenyKind::PostId,
                    bytes,
                })
            } else if prefix.map(|p| p.eq_ignore_ascii_case("post")) == Some(true) {
                decode_hex_exact(rest, 56).map(|bytes| DenyTarget {
                    kind: DenyKind::PostKey,
                    bytes,
                })
            } else {
                None
            }
        }
        Some("post_key" | "post-key" | "postkey" | "key") => {
            decode_hex_exact(rest, 56).map(|bytes| DenyTarget {
                kind: DenyKind::PostKey,
                bytes,
            })
        }
        Some(_) => None,
        None => {
            if let Some(bytes) = decode_hex_exact(entry, 32) {
                Some(DenyTarget {
                    kind: DenyKind::Account,
                    bytes,
                })
            } else {
                decode_hex_exact(entry, 56).map(|bytes| DenyTarget {
                    kind: DenyKind::PostKey,
                    bytes,
                })
            }
        }
    }
}

/// 配信拒否リストを読み、ノードに設定する。読めない行は無視して報告する。
/// 戻り値は (ファイル内容, 配信へ戻った投稿のキー)。反映できなければ None。
fn load_and_apply_deny_list_locked(
    node: &mut MailboxNode,
    path: &std::path::Path,
    now: u64,
) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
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
    let mut post_ids = Vec::new();
    for (i, line) in body.lines().enumerate() {
        let entry = line.split('#').next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        match parse_deny_target(entry) {
            Some(DenyTarget {
                kind: DenyKind::Account | DenyKind::PostKey,
                bytes,
            }) => prefixes.push(bytes),
            Some(DenyTarget {
                kind: DenyKind::PostId,
                bytes,
            }) => match <[u8; 32]>::try_from(bytes.as_slice()) {
                Ok(id) => post_ids.push(id),
                Err(_) => eprintln!("kamelio-node: deny list line {} ignored (bad post_id)", i + 1),
            },
            None => eprintln!(
                "kamelio-node: deny list line {} ignored (expected account:<64 hex>, post_id:<64 hex>, post_key:<112 hex>, or legacy 64/112 hex)",
                i + 1
            ),
        }
    }
    let n = prefixes.len() + post_ids.len();
    let restored = node.set_denied_objects(prefixes, post_ids, now);
    eprintln!("kamelio-node: deny list loaded ({n} entries)");
    Some((raw, restored))
}

/// 起動時: 索引(`NodeServer::new` の rebuild_recent / rebuild_reactions)を作り直す前に
/// 拒否リストをノードへ反映する。拒否された投稿で索引の枠(著者あたり上限)が埋まり、
/// 正当な投稿が再構築から漏れるのを防ぐ。拒否リスト指定が無い場合は、以前の起動で
/// ジャーナルに残った隔離を解除してから索引を作り直す。
fn apply_initial_deny_list(
    node: &mut MailboxNode,
    deny_path: Option<&std::path::Path>,
    now: u64,
) -> Option<Vec<u8>> {
    match deny_path {
        Some(p) => load_and_apply_deny_list_locked(node, p, now).map(|(raw, _)| raw),
        None => {
            let _ = node.set_denied_prefixes(Vec::new(), now);
            None
        }
    }
}

/// 実行中のノードに拒否リストを読み直して適用する(管理 GUI・定期監視用)。
/// 戻り値は反映した内容(変化の検出の基準にする)。反映できなければ None。
fn apply_deny_list(node: &Arc<Mutex<MailboxNode>>, path: &std::path::Path) -> Option<Vec<u8>> {
    let (raw, restored) = match node.lock() {
        Ok(mut node) => load_and_apply_deny_list_locked(&mut node, path, now())?,
        Err(_) => {
            eprintln!("kamelio-node: ERROR: deny list NOT applied (node state unavailable)");
            return None;
        }
    };
    // ロックを手放した後で、戻った投稿の署名だけを上限付きで確かめる。
    kamelio_net::reindex_restored_posts(node, &restored);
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
    let mut interval: u64 = 300;
    let mut state_path: Option<std::path::PathBuf> = None;
    let mut deny_path: Option<std::path::PathBuf> = None;
    let mut node_info_path: Option<std::path::PathBuf> = None;
    let mut admin_addr: Option<String> = None;
    let mut register_pow: u8 = 0;
    let mut space_ws_url: Option<String> = None;
    let mut space_api_key: Option<String> = None;
    let mut space_api_secret: Option<String> = None;
    let mut http = kamelio_net::HttpOptions::default();

    let mut args = std::env::args().skip(1);
    let mut positional_taken = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--version" | "-V" => {
                let ver = option_env!("KAMELIO_BUILD_VERSION")
                    .filter(|s| !s.is_empty())
                    .unwrap_or(env!("CARGO_PKG_VERSION"));
                println!("kamelio-node {ver}");
                return;
            }
            "--verify-minisig" => {
                let file_path = required_value("--verify-minisig", "<file> <sig-file>", &mut args);
                let sig_path = required_value("--verify-minisig", "<sig-file>", &mut args);
                let mut pubkey = minisig::OFFICIAL_MINISIGN_PUBKEY.to_string();
                while let Some(opt) = args.next() {
                    if opt == "--pubkey" {
                        pubkey = required_value("--pubkey", "a minisign public key", &mut args);
                    } else {
                        eprintln!("kamelio-node: unknown option for --verify-minisig: {opt}");
                        std::process::exit(2);
                    }
                }
                let msg = match std::fs::read(&file_path) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("kamelio-node: cannot read {file_path}: {e}");
                        std::process::exit(1);
                    }
                };
                let sig = match std::fs::read_to_string(&sig_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("kamelio-node: cannot read {sig_path}: {e}");
                        std::process::exit(1);
                    }
                };
                match minisig::verify_minisig(&pubkey, &msg, &sig) {
                    Ok(comment) => {
                        println!("OK: {comment}");
                        return;
                    }
                    Err(e) => {
                        eprintln!("kamelio-node: minisign verification FAILED: {e}");
                        std::process::exit(1);
                    }
                }
            }
            "--seed" => {
                let v = required_value("--seed", "a host:port", &mut args);
                seeds.push(v);
            }
            "--advertise" => {
                advertise = Some(required_value("--advertise", "a host:port", &mut args));
            }
            "--operator" => {
                let v = required_value("--operator", "a 64-hex account ID", &mut args);
                if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    eprintln!("kamelio-node: --operator must be a 64-character hex account ID");
                    std::process::exit(2);
                }
                http.operator = Some(v.to_ascii_lowercase());
            }
            "--onion" => {
                // onion(Tor)公開は廃止した。黙って無視すると公開できていると
                // 誤解させるため、値の有無を確かめたうえで明示的に拒否する。
                let _ = required_value("--onion", "a nickname", &mut args);
                eprintln!(
                    "kamelio-node: --onion was removed (onion service support was deprecated); \
                     publish on a clearnet address with --advertise"
                );
                std::process::exit(2);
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
            "--node-info" => {
                node_info_path = Some(std::path::PathBuf::from(required_value(
                    "--node-info",
                    "a JSON file path",
                    &mut args,
                )));
            }
            "--admin" => {
                let v = required_value(
                    "--admin",
                    "a loopback addr (e.g. 127.0.0.1:9494)",
                    &mut args,
                );
                match v.parse::<std::net::SocketAddr>() {
                    Ok(sa) if sa.ip().is_loopback() => admin_addr = Some(v),
                    Ok(_) => {
                        eprintln!(
                            "kamelio-node: --admin must bind to a loopback address (use SSH port forwarding for remote access)"
                        );
                        std::process::exit(2);
                    }
                    Err(_) => {
                        eprintln!("kamelio-node: --admin must be a loopback IP:port (e.g. 127.0.0.1:9494)");
                        std::process::exit(2);
                    }
                }
            }
            "--space-ws-url" => {
                space_ws_url = Some(required_value(
                    "--space-ws-url",
                    "the public LiveKit websocket URL (wss://...)",
                    &mut args,
                ));
            }
            "--space-api-key" => {
                space_api_key = Some(required_value(
                    "--space-api-key",
                    "the LiveKit API key",
                    &mut args,
                ));
            }
            "--space-api-secret" => {
                space_api_secret = Some(required_value(
                    "--space-api-secret",
                    "the LiveKit API secret",
                    &mut args,
                ));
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

    // onion(Tor)は廃止した。.onion を告知・シードに指定されても配れないので、
    // 黙って無効にならないよう明示的に拒否する。アドレス形式の不正も起動時に拒否する
    // (タイプミスのまま起動すると、告知もゴシップもされず発見されないノードになる)。
    for a in advertise.iter().chain(seeds.iter()) {
        if kamelio_delivery::is_onion_addr(a) {
            eprintln!(
                "kamelio-node: .onion address is no longer supported ({a}); use a clearnet IP:port"
            );
            std::process::exit(2);
        }
        if !kamelio_delivery::valid_node_addr(a) {
            eprintln!(
                "kamelio-node: invalid address in --advertise/--seed: {a} (expected IP:port or host:port)"
            );
            std::process::exit(2);
        }
    }
    if http.operator.is_some() && advertise.is_none() {
        eprintln!(
            "kamelio-node: warning: --operator is set without --advertise; \
             clients require both operator and advertise in /kamelio-node.json to verify the badge"
        );
    }
    if let Some(p) = &node_info_path {
        match kamelio_net::http::read_operator_info_file(p) {
            Ok(Some(_)) => {}
            Ok(None) => eprintln!(
                "kamelio-node: node info file {} not found (will be created from the admin UI)",
                p.display()
            ),
            Err(e) => {
                eprintln!("kamelio-node: invalid node info file {}: {e}", p.display());
                std::process::exit(2);
            }
        }
    }
    if admin_addr.is_some() {
        if deny_path.is_none() {
            eprintln!("kamelio-node: warning: --admin without --deny-list; moderation editing is disabled");
        }
        if node_info_path.is_none() {
            eprintln!(
                "kamelio-node: warning: --admin without --node-info; node info editing is disabled"
            );
        }
    }
    eprintln!("kamelio-node: listening on {listen}");
    eprintln!("kamelio-node: v1 clearnet TCP transport (onion/Tor support was removed)");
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
    http.node_info_path = node_info_path.clone();
    http.register_pow = register_pow;
    match (space_ws_url, space_api_key, space_api_secret) {
        (None, None, None) => {}
        (Some(ws_url), Some(api_key), Some(api_secret)) => {
            match kamelio_net::space::new_service(kamelio_net::space::SpaceConfig {
                ws_url,
                api_key,
                api_secret,
                token_ttl_secs: kamelio_net::space::ROOM_TTL_SECS,
            }) {
                Ok(service) => {
                    eprintln!(
                        "kamelio-node: voice spaces enabled (invite-only, E2EE frames; LiveKit signaling at {})",
                        service.ws_url()
                    );
                    http.space = Some(Arc::new(service));
                }
                Err(e) => {
                    eprintln!("kamelio-node: invalid space configuration: {e}");
                    std::process::exit(2);
                }
            }
        }
        _ => {
            eprintln!(
                "kamelio-node: --space-ws-url, --space-api-key and --space-api-secret must be given together"
            );
            std::process::exit(2);
        }
    }
    let admin_state = admin::AdminState {
        deny_path: deny_path.clone(),
        info_path: node_info_path.clone(),
        advertise: advertise.clone(),
        operator: http.operator.clone(),
        register_pow,
    };
    if let Some(root) = &http.web_root {
        eprintln!("kamelio-node: serving the browser client from {}", root.display());
    }
    if http.gateway {
        eprintln!("kamelio-node: relaying browser requests to other nodes (/rpc?to=)");
    }
    let admin_listener = match admin_addr.as_deref() {
        Some(addr) => match std::net::TcpListener::bind(addr) {
            Ok(l) => Some(l),
            Err(e) => {
                eprintln!("kamelio-node: cannot bind admin address {addr}: {e}");
                std::process::exit(1);
            }
        },
        None => None,
    };
    // 索引を作り直す前に拒否リストを反映する(拒否された投稿が「みんなの投稿」の
    // 著者枠や反応の枠を占有して、正当な投稿が再構築から漏れるのを防ぐ)。
    let initial_deny = apply_initial_deny_list(&mut mailbox_node, deny_path.as_deref(), now());
    let server = Arc::new(NodeServer::new(mailbox_node).with_http_options(http));
    if let Some(p) = deny_path {
        // 起動時は索引の再構築前に反映済み。以後は変更を 1 分ごとに確かめて読み直す。
        let node = server.node();
        std::thread::spawn(move || {
            // 更新時刻ではなく内容で変化を見る(同じ秒の書き直しを取りこぼさない)。
            // 書きかけを読まないよう、2 回続けて同じ内容のときだけ反映する。基準は
            // 実際に反映した内容(読み直した内容ではない)。
            let mut applied = initial_deny;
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
    }
    let node = server.node();

    if let Some(listener) = admin_listener {
        let admin_node = Arc::clone(&node);
        let local = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "127.0.0.1".to_string());
        eprintln!("kamelio-node: admin UI: http://{local}/ (loopback only; X-Kamelio-Admin header required for API)");
        if std::thread::Builder::new()
            .name("kamelio-admin".into())
            .spawn(move || admin::serve_listener(listener, admin_node, admin_state))
            .is_err()
        {
            eprintln!("kamelio-node: warning: failed to start admin thread");
        }
    }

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

    // ゴシップスレッド: 確認済みのピアを順に巡回してアドレスを交換し、未確認のアドレスを
    // 並行して確かめる。確認済みのピアは一時障害で外さないよう、続けて 6 回つながらない
    // ときだけ外す(未確認のものは 2 回)。
    let connector: Connector = tcp_connector(seeds.clone());
    {
        let node = Arc::clone(&node);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(interval.max(10)));
            // 自分自身は除く。シード以外で手元のネットワークを指すアドレスにも
            // 接続しない(他ノードが教えたアドレスで内部ネットワークを探らせない)。
            // onion(Tor)は廃止したので .onion には行かない。
            let usable = |p: &str| {
                advertise.as_deref() != Some(p)
                    && (seeds.iter().any(|s| s == p) || kamelio_delivery::routable_discovered_addr(p))
                    && !kamelio_delivery::is_onion_addr(p)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_seeds_are_trusted_for_direct_connect() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        // 明示的に --seed で指定したアドレスは、手元のネットワークでも接続を試す。
        let trusted = tcp_connector(vec![addr.clone()]);
        assert!(trusted(&addr).is_some());
        // PEX で学んだだけの同じアドレスは、ループバックなので接続を拒否する。
        let untrusted = tcp_connector(Vec::new());
        assert!(untrusted(&addr).is_none());
    }

    #[test]
    fn deny_target_syntax_and_legacy_compatibility() {
        let acct = "a".repeat(64);
        let post_id = "b".repeat(64);
        let post_key = "c".repeat(112);
        // 後方互換: 接頭辞なしの 64 桁は account、112 桁は post_key。
        let t = parse_deny_target(&acct).unwrap();
        assert_eq!((t.kind, t.bytes.len()), (DenyKind::Account, 32));
        let t = parse_deny_target(&post_key).unwrap();
        assert_eq!((t.kind, t.bytes.len()), (DenyKind::PostKey, 56));
        // 明示形式: 同じ 64 桁でも post_id は別名空間として解釈される。
        let t = parse_deny_target(&format!("post_id:{post_id}")).unwrap();
        assert_eq!((t.kind, t.bytes.as_slice()), (DenyKind::PostId, &[0xbb; 32][..]));
        assert_eq!(t.canonical(), format!("post_id:{post_id}"));
        assert_eq!(
            parse_deny_target(&format!("account:{acct}")).unwrap().kind,
            DenyKind::Account
        );
        assert_eq!(
            parse_deny_target(&format!("post_key:{post_key}"))
                .unwrap()
                .kind,
            DenyKind::PostKey
        );
        assert_eq!(
            parse_deny_target(&format!("account {acct}")).unwrap().kind,
            DenyKind::Account
        );
        assert_eq!(
            parse_deny_target(&format!("POST-ID:{post_id}"))
                .unwrap()
                .kind,
            DenyKind::PostId
        );
        // post_id の長さに 112 桁は合わない。未知の接頭辞・不正な 16 進は拒否。
        assert!(parse_deny_target(&format!("post_id:{post_key}")).is_none());
        assert!(parse_deny_target(&format!("post_key:{post_id}")).is_none());
        assert!(parse_deny_target(&format!("bogus:{acct}")).is_none());
        assert!(parse_deny_target(&"g".repeat(64)).is_none());
        assert!(parse_deny_target("abc").is_none());
    }

    #[test]
    fn apply_deny_list_wires_post_ids_separately_from_account_prefixes() {
        let path = std::env::temp_dir().join(format!(
            "kamelio-deny-targets-{}.txt",
            std::process::id()
        ));
        let acct = "a".repeat(64);
        let pid = "b".repeat(64);
        std::fs::write(&path, format!("post_id:{pid}\n{acct}\n")).unwrap();
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        assert!(apply_deny_list(&node, &path).is_some());
        {
            let n = node.lock().unwrap();
            let ids: Vec<[u8; 32]> = n.denied_post_ids().copied().collect();
            assert_eq!(ids, vec![[0xbb; 32]]);
            let prefixes = n.denied_prefixes();
            // post_id はアカウント接頭辞に混ぜない。
            assert_eq!(prefixes.len(), 1);
            assert_eq!(prefixes[0], vec![0xaa; 32]);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn initial_deny_list_is_applied_before_indexes_rebuild() {
        use kamelio_core::objects::{PublicPost, SignedObject};
        use kamelio_net::protocol::{objkind, Request, Response};
        let now = now();
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let author = acc.account_id();
        let exp = now + 86_400;
        let root = acc.root().verifying_key().to_bytes();
        let list = acc.initial_device_list(now, 30 * 86_400);
        let devices = SignedObject::sign(list, acc.root().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        let mut node = MailboxNode::new();
        node.objects
            .put(objkind::ROOT_KEY, &author, 1, root, exp, now)
            .unwrap();
        node.objects
            .put(objkind::DEVICE_LIST, &author, 1, devices, exp, now)
            .unwrap();
        let mut deny_lines = String::new();
        let mut allowed_key = Vec::new();
        for i in 0..11u64 {
            let post_id = [i as u8 + 1; 32];
            let post = PublicPost {
                post_id,
                author_id: author,
                device_id: acc.device().device_id(),
                device_sequence: i,
                previous_hash: [0u8; 32],
                created_at: now - i,
                visibility: "listed".into(),
                content: format!("post {i}"),
                attachment_refs: Vec::new(),
                revision: 0,
                cw: None,
                poll: None,
                extra_fields: Vec::new(),
            };
            let bytes = SignedObject::sign(post, acc.device().signing_key())
                .unwrap()
                .encode_envelope()
                .unwrap();
            let mut key = author.to_vec();
            key.extend_from_slice(&acc.device().device_id());
            key.extend_from_slice(&i.to_be_bytes());
            node.objects
                .put(objkind::POST, &key, 1, bytes, exp, now)
                .unwrap();
            if i < 10 {
                let hex: String = post_id.iter().map(|b| format!("{b:02x}")).collect();
                deny_lines.push_str(&format!("post_id:{hex}\n"));
            } else {
                allowed_key = key;
            }
        }
        let path = std::env::temp_dir().join(format!(
            "kamelio-main-deny-order-{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, &deny_lines).unwrap();
        assert!(apply_initial_deny_list(&mut node, Some(&path), now).is_some());
        let server = NodeServer::new(node);
        let node = server.node();
        match NodeServer::handle(&node, &Request::ListRecent { before: None }) {
            Response::Keys { keys } => {
                // 拒否された新しい 10 件が著者枠を占有せず、正当な古い 1 件が載る。
                assert_eq!(keys.len(), 1);
                assert_eq!(keys[0].0, allowed_key);
            }
            other => panic!("unexpected {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }
}
