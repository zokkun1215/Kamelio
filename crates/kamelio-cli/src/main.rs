//! kamelio — デモ CLI(概要書の実装証明)。
//!
//! アカウント作成・Vault 保管・コンタクトカード交換・
//! ネットワークノード経由の E2EE メッセージ送受信を行う。
//!
//! コンタクトカードは概要書 §7.2 の destinations 相当を担う:
//! アカウント・端末鍵・プレキーバンドル・配送先(ノードアドレス +
//! メールボックス id)を含み、帯域外で交換する前提。
//!
//! 注意: デモ用にパスワードを引数で受け取る。実運用のクライアントは
//! 対話入力や OS のキーチェーンを使うこと。

use kamelio_client::{Client, PeerDevice};
use kamelio_core::account::Account;
use kamelio_core::hybrid::HybridVerifyingKey;
use kamelio_core::mailbox::{self, MailboxOp};
use kamelio_core::prekey::PrekeyBundle;
use kamelio_core::vault::Vault;
use kamelio_net::protocol::mailbox_id_for;
use kamelio_net::{BoxedNodeClient, NodeClient};
use kamelio_tor::addr::NodeAddr;
use kamelio_tor::mode::CommMode;
use kamelio_tor::policy::{CommPolicy, Decision};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or(""), 16).ok())
        .collect()
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

fn load_client(path: &str, password: &str) -> (Client, [u8; 32]) {
    let data = std::fs::read(path).unwrap_or_else(|_| die("vault: cannot read file"));
    let opened = Vault::open(password.as_bytes(), &data)
        .unwrap_or_else(|_| die("vault: wrong password or corrupted"));
    // entropy はスナップショット内に含まれる(再保存のために取り出す)。
    let v = kamelio_cbor::decode(&opened).unwrap_or_else(|_| die("vault: bad snapshot"));
    let entropy_bytes = v.get_bytes("entropy").unwrap_or_else(|| die("vault: no entropy"));
    let entropy: [u8; 32] = entropy_bytes
        .try_into()
        .unwrap_or_else(|_| die("vault: bad entropy"));
    let (client, _next_root) =
        Client::import_state(&opened).unwrap_or_else(|_| die("vault: bad snapshot"));
    (client, entropy)
}

fn save_client(path: &str, password: &str, client: &Client, entropy: &[u8; 32]) {
    let snapshot = client.export_state(entropy).unwrap();
    let data = Vault::seal(password.as_bytes(), &snapshot).unwrap();
    std::fs::write(path, data).unwrap_or_else(|_| die("vault: cannot write"));
}

fn caps(master: &[u8; 32], node: &[u8], mbox: &[u8], op: MailboxOp) -> [u8; 32] {
    *mailbox::derive_capability(master, node, mbox, op).unwrap()
}

/// 通信モード(§5)を環境変数から読む。既定はスタンダード。
/// `KAMELIO_MODE`: standard / relay / onion / strict
/// `KAMELIO_ALLOWLIST`: ストリクト用の許可 .onion(カンマ区切り)
fn comm_policy() -> CommPolicy {
    let mode = match std::env::var("KAMELIO_MODE").as_deref() {
        Ok("relay") => CommMode::Relay,
        Ok("onion") => CommMode::Onion,
        Ok("strict") => CommMode::Strict,
        _ => CommMode::Standard,
    };
    if mode == CommMode::Strict {
        let list = std::env::var("KAMELIO_ALLOWLIST").unwrap_or_default();
        CommPolicy::strict_with_allowlist(list.split(',').filter(|s| !s.is_empty()))
    } else {
        CommPolicy::new(mode)
    }
}

/// ポリシー判定(§5/§6.2)を経てノードに接続する。
///
/// Tor が必要な場合はここでブートストラップする(初回は数十秒)。
/// TorRuntime はプロセス終了まで生きる必要があるためリークする —
/// CLI はコマンドごとに終了する短命プロセスなので実害はない。
fn connect_node(addr_str: &str) -> BoxedNodeClient {
    let addr = NodeAddr::parse(addr_str).unwrap_or_else(|e| die(&format!("address: {e}")));
    let policy = comm_policy();
    match policy.decide(&addr) {
        Decision::AllowClearnet => {
            NodeClient::connect(addr_str)
                .unwrap_or_else(|_| die("node: connect failed"))
                .boxed()
        }
        Decision::AllowTor => {
            eprintln!("tor: bootstrapping embedded arti (first run takes ~30-60s)...");
            let rt = kamelio_tor::tor::TorRuntime::bootstrap()
                .unwrap_or_else(|e| die(&format!("tor: bootstrap failed: {e}")));
            // ランタイムをプロセス寿命まで生かす(短命 CLI 前提)。
            let rt: &'static kamelio_tor::tor::TorRuntime = Box::leak(Box::new(rt));
            let stream = rt
                .connect(&addr)
                .unwrap_or_else(|e| die(&format!("tor: connect failed: {e}")));
            eprintln!("tor: connected");
            NodeClient::over_stream(stream).boxed()
        }
        Decision::Deny(reason) => die(&format!("policy: connection denied: {reason}")),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("kamelio demo CLI");
        eprintln!("  env: KAMELIO_MODE=standard|relay|onion|strict  KAMELIO_ALLOWLIST=a.onion,b.onion");
        eprintln!("  init <vault> <pass>                     create account");
        eprintln!("  card <vault> <pass> <node-addr> <out>   export contact card");
        eprintln!("  id <vault> <pass>                       show account id");
        eprintln!("  register <vault> <pass> <node-addr>     register mailbox");
        eprintln!("  send <vault> <pass> <card-file> <text>  encrypt + deposit");
        eprintln!("  fetch <vault> <pass> <node-addr>        fetch + decrypt");
        eprintln!("  profile <vault> <pass> <node> <name> <bio>   publish signed profile");
        eprintln!("  read-profile <node> <account-hex> <rootvk-hex>   fetch + verify profile");
        eprintln!("  post <vault> <pass> <node> <text>       publish public post");
        eprintln!("  read-posts <node> <account-hex> <devvk-hex>    fetch + verify posts");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "init" => {
            let (path, pass) = (&args[2], &args[3]);
            let new = Account::create(now()).unwrap();
            let phrase = new.recovery_phrase.as_str().to_string();
            let entropy = new.recovery_phrase.to_entropy().unwrap();
            let client = Client::new(new.account, 20, 20);
            println!("account: {}", hex(&client.account().account_id()));
            println!("recovery phrase (24 words) — write this down, shown once:");
            println!("  {phrase}");
            save_client(path, pass, &client, &entropy);
            println!("vault saved: {path}");
        }
        "id" => {
            let (client, _) = load_client(&args[2], &args[3]);
            println!("account:  {}", hex(&client.account().account_id()));
            println!("root-vk:  {}", hex(&client.account().root().verifying_key().to_bytes()));
            println!("device:   {}", hex(&client.account().device().device_id()));
            println!("dev-vk:   {}", hex(&client.account().device().verifying_key().to_bytes()));
        }
        "card" => {
            let (path, pass, addr, out) = (&args[2], &args[3], &args[4], &args[5]);
            let (client, _) = load_client(path, pass);
            let master = *client.account().device().mailbox_master();
            let mbox = mailbox_id_for(&master, addr.as_bytes()).to_vec();
            let bundle = client.issue_bundle(1, now(), now() + 30 * 86400).unwrap();
            let device = client.account().device();
            use kamelio_cbor::Value;
            let card = kamelio_cbor::encode(&Value::map(vec![
                ("v", Value::Uint(1)),
                ("account", Value::bytes(client.account().account_id().to_vec())),
                ("device_id", Value::bytes(device.device_id().to_vec())),
                ("vk", Value::bytes(device.verifying_key().to_bytes())),
                ("ikx", Value::bytes(device.ikx_secret().public_key().to_bytes().to_vec())),
                ("bundle", Value::bytes(bundle.encode().unwrap())),
                ("node", Value::text(addr.clone())),
                ("mbox", Value::bytes(mbox)),
            ]))
            .unwrap();
            std::fs::write(out, &card).unwrap_or_else(|_| die("card: cannot write"));
            println!("card written: {out} ({} bytes)", card.len());
        }
        "register" => {
            let (client, _) = load_client(&args[2], &args[3]);
            let master = *client.account().device().mailbox_master();
            let node = args[4].as_bytes();
            let mbox = mailbox_id_for(&master, node).to_vec();
            let mut conn = connect_node(&args[4]);
            conn.register(
                &mbox,
                &caps(&master, node, &mbox, MailboxOp::Read),
                &caps(&master, node, &mbox, MailboxOp::Ack),
                &caps(&master, node, &mbox, MailboxOp::Delete),
            )
            .unwrap_or_else(|e| die(&format!("node: register failed: {e:?}")));
            println!("mailbox registered: {}", hex(&mbox));
        }
        "send" => {
            let (path, pass, card_path, text) = (&args[2], &args[3], &args[4], &args[5]);
            let (mut client, entropy) = load_client(path, pass);
            let card_bytes = std::fs::read(card_path).unwrap_or_else(|_| die("card: cannot read"));
            let card = kamelio_cbor::decode(&card_bytes).unwrap_or_else(|_| die("card: invalid"));
            let getb = |k: &str| card.get_bytes(k).unwrap_or_else(|| die("card: missing field")).to_vec();
            let account: [u8; 32] = getb("account").try_into().unwrap_or_else(|_| die("card: bad account"));
            let device_id: [u8; 16] = getb("device_id").try_into().unwrap_or_else(|_| die("card: bad device"));
            let ikx: [u8; 32] = getb("ikx").try_into().unwrap_or_else(|_| die("card: bad ikx"));
            let bundle = PrekeyBundle::decode(&getb("bundle")).unwrap_or_else(|_| die("card: bad bundle"));
            let vk = HybridVerifyingKey::from_bytes(&getb("vk")).unwrap_or_else(|_| die("card: bad vk"));
            // バンドルの署名検証(§16.2)。カード自体の交換は帯域外。
            bundle.verify(&vk, now()).unwrap_or_else(|_| die("card: bundle verification failed"));
            let peer = PeerDevice {
                account,
                device_id,
                ikx_public: kamelio_crypto::x25519::X25519PublicKey::from_bytes(ikx),
                bundle,
            };
            let blob = client.send_text(&peer, text, now()).unwrap();
            let node = card.get_text("node").unwrap_or_else(|| die("card: missing node")).to_string();
            let mbox = getb("mbox");
            let mut conn = connect_node(&node);
            conn.deposit(&mbox, &blob, now() + 30 * 86400)
                .unwrap_or_else(|e| die(&format!("node: deposit failed: {e:?}")));
            save_client(path, pass, &client, &entropy);
            println!("sent ({} bytes) to {}", blob.len(), hex(&account[..8]));
        }
        "fetch" => {
            let (path, pass, addr) = (&args[2], &args[3], &args[4]);
            let (mut client, entropy) = load_client(path, pass);
            let master = *client.account().device().mailbox_master();
            let node = addr.as_bytes();
            let mbox = mailbox_id_for(&master, node).to_vec();
            let mut conn = connect_node(addr);
            let (ch, exp) = conn.challenge().unwrap();
            let proof = mailbox::prove(&caps(&master, node, &mbox, MailboxOp::Read), &mbox, MailboxOp::Read, &ch, exp);
            let envs = conn.fetch(&mbox, &proof, &ch, exp).unwrap_or_else(|e| die(&format!("fetch: {e:?}")));
            let mut count = 0;
            let mut ids = Vec::new();
            for (id, blob) in &envs {
                match client.receive(blob, now()) {
                    Ok(events) => {
                        for e in events {
                            if !e.message.duplicate {
                                println!("[seq {}] {}", e.message.content.seq, e.message.content.body);
                                count += 1;
                            }
                        }
                        let mut a = [0u8; 32];
                        a.copy_from_slice(id);
                        ids.push(a);
                    }
                    Err(_) => eprintln!("(undecryptable message skipped)"),
                }
            }
            if !ids.is_empty() {
                let (ch2, exp2) = conn.challenge().unwrap();
                let ack_cap = caps(&master, node, &mbox, MailboxOp::Ack);
                let proof2 = mailbox::prove(&ack_cap, &mbox, MailboxOp::Ack, &ch2, exp2);
                conn.ack(&mbox, &ids, &proof2, &ch2, exp2).ok();
            }
            save_client(path, pass, &client, &entropy);
            println!("{count} message(s)");
        }
        "profile" => {
            let (path, pass, addr, name, bio) = (&args[2], &args[3], &args[4], &args[5], &args[6]);
            let (client, entropy) = load_client(path, pass);
            let mut conn = connect_node(addr);
            let aid = client.account().account_id();
            // 現在の版を取得して +1(§17 の単調増加)。無ければ 1。
            let cur = Client::fetch_profile(&mut conn, &aid, &client.account().root().verifying_key())
                .ok().flatten();
            let version = cur.map(|(v, _, _)| v + 1).unwrap_or(1);
            client
                .publish_profile(&mut conn, name, bio, version, now(), now() + 30 * 86400)
                .unwrap_or_else(|e| die(&format!("profile publish failed: {e:?}")));
            save_client(path, pass, &client, &entropy);
            println!("profile published: name={name} version={version}");
        }
        "read-profile" => {
            let (addr, acct_hex, vk_hex) = (&args[2], &args[3], &args[4]);
            let mut conn = connect_node(addr);
            let account: [u8; 32] = unhex(acct_hex).try_into().unwrap_or_else(|_| die("bad account hex"));
            let vk_bytes = unhex(vk_hex);
            let vk = HybridVerifyingKey::from_bytes(&vk_bytes).unwrap_or_else(|_| die("bad vk"));
            match Client::fetch_profile(&mut conn, &account, &vk) {
                Ok(Some((version, name, bio))) => {
                    println!("verified profile v{version}: {name} — {bio}");
                }
                Ok(None) => println!("(no profile published)"),
                Err(e) => die(&format!("verification failed: {e:?}")),
            }
        }
        "post" => {
            let (path, pass, addr, text) = (&args[2], &args[3], &args[4], &args[5]);
            let (mut client, entropy) = load_client(path, pass);
            let mut conn = connect_node(addr);
            let aid = client.account().account_id();
            let dev = client.account().device().device_id();
            // 連番はフィード状態の export から。
            let (seq, _) = client.feed_sequence();
            let bytes = client.publish_post(text, "public", now()).unwrap();
            Client::distribute_post(&mut conn, &aid, &dev, seq, &bytes, now() + 30 * 86400)
                .unwrap_or_else(|e| die(&format!("post distribute failed: {e:?}")));
            save_client(path, pass, &client, &entropy);
            println!("post published (seq {seq}) and distributed to node");
        }
        "read-posts" => {
            let (addr, acct_hex, vk_hex) = (&args[2], &args[3], &args[4]);
            let mut conn = connect_node(addr);
            let account: [u8; 32] = unhex(acct_hex).try_into().unwrap_or_else(|_| die("bad account hex"));
            let vk_bytes = unhex(vk_hex);
            let vk = HybridVerifyingKey::from_bytes(&vk_bytes).unwrap_or_else(|_| die("bad vk"));
            let posts = Client::fetch_post_objects(&mut conn, &account)
                .unwrap_or_else(|e| die(&format!("fetch failed: {e:?}")));
            let mut verified = 0;
            for (_, _, bytes) in &posts {
                let obj: kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost> =
                    match kamelio_core::objects::SignedObject::decode_envelope(bytes) {
                        Ok(o) => o,
                        Err(_) => continue,
                    };
                if obj.verify(&vk).is_ok() {
                    println!("[seq {}] {}", obj.payload.device_sequence, obj.payload.content);
                    verified += 1;
                } else {
                    eprintln!("(signature invalid — skipped)");
                }
            }
            println!("{verified} verified post(s)");
        }
        other => die(&format!("unknown command: {other}")),
    }
}
