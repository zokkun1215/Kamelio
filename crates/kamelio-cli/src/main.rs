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

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// 公開オブジェクトのノード保管期限の要求値(ノード上限 90 日から時計ずれの余裕 1 日を引いた 89 日)。
const OBJECT_TTL_SECS: u64 = 89 * 86400;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, &'static str> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err("invalid hex length or encoding");
    }
    let bytes = s.as_bytes();
    if !bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex");
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hex_pair = std::str::from_utf8(pair.as_slice()).map_err(|_| "invalid hex")?;
        let byte = u8::from_str_radix(hex_pair, 16).map_err(|_| "invalid hex")?;
        out.push(byte);
    }
    Ok(out)
}

fn require_args(args: &[String], expected: usize, usage: &str) {
    if args.len() < expected {
        die(&format!("usage: kamelio {usage}"));
    }
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

/// Vault ファイルのプロセス間排他ロック。
///
/// Vault の読み出し〜暗号化・保存は read-modify-write なので、複数プロセスが
/// 同じ Vault を並行して読み書きすると同じラチェット位置から同一のメッセージ鍵・
/// AEAD ノンスを使い回し、書き戻しで片方の前進が失われる。プロセス内だけでなく
/// OS のファイルロックでコマンド実行中ずっと排他する。
struct VaultLock {
    _file: std::fs::File,
}

fn lock_vault(path: &str) -> VaultLock {
    let lock_path = format!("{path}.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap_or_else(|_| die("vault: cannot open lock file"));
    file.lock().unwrap_or_else(|_| die("vault: cannot lock"));
    VaultLock { _file: file }
}

fn load_client(path: &str, password: &str) -> (Client, zeroize::Zeroizing<[u8; 32]>) {
    let data = std::fs::read(path).unwrap_or_else(|_| die("vault: cannot read file"));
    let opened = Vault::open(password.as_bytes(), &data)
        .unwrap_or_else(|_| die("vault: wrong password or corrupted"));
    // entropy はスナップショット内に含まれる(再保存のために取り出す)。
    // 値ツリー・取り出した値ともに秘密なのでゼロ化つきで保持する。
    let v = kamelio_cbor::decode_secret_with_limits(
        &opened,
        kamelio_client::snapshot::MAX_SNAPSHOT_LEN,
        kamelio_cbor::DEFAULT_MAX_DEPTH,
    )
    .unwrap_or_else(|_| die("vault: bad snapshot"));
    let entropy_bytes = v.get_bytes("entropy").unwrap_or_else(|| die("vault: no entropy"));
    if entropy_bytes.len() != 32 {
        die("vault: bad entropy");
    }
    let mut entropy = zeroize::Zeroizing::new([0u8; 32]);
    entropy.copy_from_slice(entropy_bytes);
    let (client, _next_root) =
        Client::import_state(&opened).unwrap_or_else(|_| die("vault: bad snapshot"));
    (client, entropy)
}

/// rename を永続化まで行う(電源断で古い Vault が復活し、ラチェットが巻き戻って
/// メッセージ鍵・ノンスが再利用されるのを防ぐ)。
///
/// Windows: 同一ボリューム内の MoveFileExW は単なる名前変更で、
/// MOVEFILE_WRITE_THROUGH だけでは名前変更のメタデータの書き出しは保証されない。
/// そこで移動後に、置き換え先のファイルと親ディレクトリ(FILE_FLAG_BACKUP_SEMANTICS で
/// 開く)の両方に FlushFileBuffers をかける。NTFS ではメタデータの変更はジャーナルに
/// 順に記録され、フラッシュでジャーナルがそこまで書き出されるので、名前変更も
/// 確定する。どちらかのフラッシュに失敗したらエラーを返す(呼び出し側は送信しない)。
/// Unix では呼び出し側で親ディレクトリを fsync する。
#[cfg(windows)]
fn rename_durable(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let wide = |p: &std::path::Path| -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    };
    let (f, t) = (wide(from), wide(to));
    // SAFETY: f と t は NUL 終端した UTF-16 列で、呼び出しの間生存している。
    let ok = unsafe {
        MoveFileExW(
            f.as_ptr(),
            t.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // 置き換え先(新しい内容)と、その名前を持つディレクトリをフラッシュする。
    std::fs::OpenOptions::new()
        .write(true)
        .open(to)?
        .sync_all()?;
    let parent = match to.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    flush_dir_windows(parent)
}

/// ディレクトリのハンドルを開いて FlushFileBuffers をかける(Windows)。
#[cfg(windows)]
fn flush_dir_windows(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?
        .sync_all()
}

#[cfg(not(windows))]
fn rename_durable(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::rename(from, to)
}

/// Vault を原子的に置き換える(§15.7 の永続化規律)。
///
/// 直接上書きすると書き込み途中のクラッシュで Vault が破損し、鍵素材を
/// 失う。同じディレクトリの一時ファイルに書いて同期してから rename する。
fn write_atomic(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let target = std::path::Path::new(path);
    // 一時ファイル名は一意にし(同時実行の衝突防止)、新規作成のみ許す。
    let mut tmp_name = target
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    tmp_name.push(format!(".{}.tmp", hex(&kamelio_crypto::rng::random_bytes::<8>())));
    let tmp = target.with_file_name(tmp_name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    // Vault は本人だけが読めるように作る(置き換えで 0644 に広がらないように)。
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = rename_durable(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    // Unix では rename 自体の永続化に親ディレクトリの fsync が必要。
    #[cfg(unix)]
    {
        let parent = match target.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => std::path::Path::new("."),
        };
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}


fn save_client(path: &str, password: &str, client: &Client, entropy: &[u8; 32]) {
    // CLI の Vault はスナップショットだけを直接封入するので、Vault ペイロード上限
    // いっぱいまで使う(旧版の 8 MiB 超スナップショットも保存できるようにする)。
    let snapshot = client
        .export_state_with_limit(
            entropy,
            kamelio_core::vault::MAX_PAYLOAD_LEN.saturating_sub(4096),
        )
        .unwrap_or_else(|_| die("vault: cannot export state"));
    let data = Vault::seal(password.as_bytes(), &snapshot)
        .unwrap_or_else(|_| die("vault: cannot seal"));
    write_atomic(path, &data).unwrap_or_else(|_| die("vault: cannot write"));
}

fn caps(
    master: &[u8; 32],
    node: &[u8],
    mbox: &[u8],
    op: MailboxOp,
) -> zeroize::Zeroizing<[u8; 32]> {
    mailbox::derive_capability(master, node, mbox, op)
        .unwrap_or_else(|_| die("capability derivation failed"))
}

/// ノードに接続する(clearnet のみ。onion/Tor は廃止した)。
fn connect_node(addr_str: &str) -> BoxedNodeClient {
    let addr = NodeAddr::parse(addr_str).unwrap_or_else(|e| die(&format!("address: {e}")));
    if addr.is_onion() {
        die("policy: .onion nodes are no longer supported (Tor transport was removed)");
    }
    NodeClient::connect(addr_str)
        .unwrap_or_else(|_| die("node: connect failed"))
        .boxed()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("kamelio demo CLI");
        eprintln!("  init <vault> <pass>                     create account");
        eprintln!("  card <vault> <pass> <node-addr> <out>   export contact card");
        eprintln!("  id <vault> <pass>                       show account id");
        eprintln!("  register <vault> <pass> <node-addr>     register mailbox");
        eprintln!("  send <vault> <pass> <card-file> <text>  encrypt + deposit");
        eprintln!("  fetch <vault> <pass> <node-addr>        fetch + decrypt");
        eprintln!("  profile <vault> <pass> <node> <name> <bio>   publish signed profile");
        eprintln!("  read-profile <node> <account-hex> <rootvk-hex>   fetch + verify profile");
        eprintln!("  post <vault> <pass> <node> <text>       publish public post");
        eprintln!("  read-posts <node> <account-hex> <rootvk-hex>   fetch + verify posts via DeviceList");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "init" => {
            require_args(&args, 4, "init <vault> <pass>");
            let (path, pass) = (&args[2], &args[3]);
            let _vault_lock = lock_vault(path);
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
            require_args(&args, 4, "id <vault> <pass>");
            let _vault_lock = lock_vault(&args[2]);
            let (client, _) = load_client(&args[2], &args[3]);
            println!("account:  {}", hex(&client.account().account_id()));
            println!("root-vk:  {}", hex(&client.account().root().verifying_key().to_bytes()));
            println!("device:   {}", hex(&client.account().device().device_id()));
            println!("dev-vk:   {}", hex(&client.account().device().verifying_key().to_bytes()));
        }
        "card" => {
            require_args(&args, 6, "card <vault> <pass> <node-addr> <out>");
            let (path, pass, addr, out) = (&args[2], &args[3], &args[4], &args[5]);
            let _vault_lock = lock_vault(path);
            let (client, _) = load_client(path, pass);
            let master = client.account().device().mailbox_master();
            let mbox = mailbox_id_for(master, addr.as_bytes()).to_vec();
            let bundle = client.issue_bundle(1, now(), now() + OBJECT_TTL_SECS).unwrap();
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
            require_args(&args, 5, "register <vault> <pass> <node-addr>");
            let _vault_lock = lock_vault(&args[2]);
            let (client, _) = load_client(&args[2], &args[3]);
            let master = client.account().device().mailbox_master();
            let node = args[4].as_bytes();
            let mbox = mailbox_id_for(master, node).to_vec();
            let mut conn = connect_node(&args[4]);
            let read_cap = caps(master, node, &mbox, MailboxOp::Read);
            let ack_cap = caps(master, node, &mbox, MailboxOp::Ack);
            let delete_cap = caps(master, node, &mbox, MailboxOp::Delete);
            if conn
                .register(&mbox, &read_cap, &ack_cap, &delete_cap)
                .is_err()
            {
                // 既存メールボックスへの再登録は旧 delete 鍵の証明が必要。
                // 同一マスターからの再登録では鍵が同一なのでそのまま使える。
                conn.register_overwrite(&mbox, &read_cap, &ack_cap, &delete_cap, &delete_cap)
                    .unwrap_or_else(|e| die(&format!("node: register failed: {e:?}")));
            }
            println!("mailbox registered: {}", hex(&mbox));
        }
        "send" => {
            require_args(&args, 6, "send <vault> <pass> <card-file> <text>");
            let (path, pass, card_path, text) = (&args[2], &args[3], &args[4], &args[5]);
            let _vault_lock = lock_vault(path);
            let (mut client, entropy) = load_client(path, pass);
            let card_bytes = std::fs::read(card_path).unwrap_or_else(|_| die("card: cannot read"));
            let card = kamelio_cbor::decode(&card_bytes).unwrap_or_else(|_| die("card: invalid"));
            if card.get_uint("v") != Some(1) {
                die("card: unsupported version");
            }
            let getb = |k: &str| card.get_bytes(k).unwrap_or_else(|| die("card: missing field")).to_vec();
            let account: [u8; 32] = getb("account").try_into().unwrap_or_else(|_| die("card: bad account"));
            let device_id: [u8; 16] = getb("device_id").try_into().unwrap_or_else(|_| die("card: bad device"));
            let ikx: [u8; 32] = getb("ikx").try_into().unwrap_or_else(|_| die("card: bad ikx"));
            let bundle = PrekeyBundle::decode(&getb("bundle")).unwrap_or_else(|_| die("card: bad bundle"));
            let vk = HybridVerifyingKey::from_bytes(&getb("vk")).unwrap_or_else(|_| die("card: bad vk"));
            // 端末 ID と検証鍵・バンドル端末 ID の一致を必須検証する。
            if kamelio_core::keys::device_id_of(&vk) != device_id || bundle.device_id != device_id {
                die("card: device_id does not match vk or bundle");
            }
            // バンドルの署名検証(§16.2)。カード自体の交換は帯域外。
            bundle.verify(&vk, now()).unwrap_or_else(|_| die("card: bundle verification failed"));
            let peer = PeerDevice {
                account,
                device_id,
                ikx_public: kamelio_crypto::x25519::X25519PublicKey::from_bytes(ikx),
                bundle,
            };
            let blob = client
                .send_text(&peer, text, now())
                .unwrap_or_else(|e| die(&format!("send: {e:?}")));
            // 永続化規律(§15.7): 暗号化で前進したラチェット状態を
            // 送信「前」に永続化する。逆順だと、送信後・永続化前の
            // クラッシュでチェーン位置が巻き戻り、メッセージ鍵が再利用される。
            save_client(path, pass, &client, &entropy);
            let node = card.get_text("node").unwrap_or_else(|| die("card: missing node")).to_string();
            let mbox = getb("mbox");
            let mut conn = connect_node(&node);
            conn.deposit(&mbox, &blob, now() + 30 * 86400)
                .unwrap_or_else(|e| die(&format!("node: deposit failed: {e:?}")));
            println!("sent ({} bytes) to {}", blob.len(), hex(&account[..8]));
        }
        "fetch" => {
            require_args(&args, 5, "fetch <vault> <pass> <node-addr>");
            let (path, pass, addr) = (&args[2], &args[3], &args[4]);
            let _vault_lock = lock_vault(path);
            let (mut client, entropy) = load_client(path, pass);
            let node = addr.as_bytes();
            let mbox = mailbox_id_for(client.account().device().mailbox_master(), node).to_vec();
            let mut conn = connect_node(addr);
            let mut count = 0;
            // ノードは 1 回の取得をフレーム予算内のページで返す。受領確認すると
            // 次のページが返るので、進捗がある限り繰り返す(上限つき)。
            for _page in 0..64 {
                let (ch, exp) = conn
                    .challenge()
                    .unwrap_or_else(|e| die(&format!("challenge: {e:?}")));
                let read_cap = caps(
                    client.account().device().mailbox_master(),
                    node,
                    &mbox,
                    MailboxOp::Read,
                );
                let proof = mailbox::prove(&read_cap, &mbox, &mailbox::ProofRequest::Read, &ch, exp);
                let envs = conn.fetch(&mbox, &proof, &ch, exp).unwrap_or_else(|e| die(&format!("fetch: {e:?}")));
                if envs.is_empty() {
                    break;
                }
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
                        }
                        // 一時的な失敗(保留満杯)はノードに残して後で再処理する。
                        // ノードは未受領確認のものを後回しにするので先頭は塞がらない。
                        Err(e) if e.is_retryable() => {
                            eprintln!("(message deferred: {e:?})");
                            continue;
                        }
                        // 復号できないもの(順序逆転)はクライアントの保留バッファに
                        // 入り、次の保存で永続化される。リプレイ・ごみは破棄してよい。
                        Err(_) => eprintln!("(undecryptable message held or discarded)"),
                    }
                    // 処理済み・保留済み(永続化される)・破棄すべきものは受領確認する。
                    // ノードに残すと先頭ページを塞ぐ。
                    if id.len() == 32 {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(id);
                        ids.push(a);
                    }
                }
                if ids.is_empty() {
                    // このページに受領確認できるものがない(すべて後回し)。
                    break;
                }
                // 永続化規律(受信側): 復号でラチェットが前進した状態と保留分を
                // Vault に永続化してから受領確認する。逆順だと「ack 後・保存前」
                // のクラッシュでメッセージがノードからもローカルからも失われる。
                save_client(path, pass, &client, &entropy);
                let (ch2, exp2) = conn
                    .challenge()
                    .unwrap_or_else(|e| die(&format!("challenge: {e:?}")));
                let ack_cap = caps(
                    client.account().device().mailbox_master(),
                    node,
                    &mbox,
                    MailboxOp::Ack,
                );
                let proof2 = mailbox::prove(&ack_cap, &mbox, &mailbox::ProofRequest::Ack(&ids), &ch2, exp2);
                if conn.ack(&mbox, &ids, &proof2, &ch2, exp2).is_err() {
                    // ack できないと同じページが返り続けるので打ち切る(次回再試行)。
                    break;
                }
            }
            save_client(path, pass, &client, &entropy);
            println!("{count} message(s)");
        }
        "profile" => {
            require_args(&args, 7, "profile <vault> <pass> <node> <name> <bio>");
            let (path, pass, addr, name, bio) = (&args[2], &args[3], &args[4], &args[5], &args[6]);
            let _vault_lock = lock_vault(path);
            let (mut client, entropy) = load_client(path, pass);
            let mut conn = connect_node(addr);
            let aid = client.account().account_id();
            // ローカル永続版とノード上の版のうち大きい方に +1(未信頼ノードの巻き戻しに騙されない)。
            let cur = Client::fetch_profile(&mut conn, &aid, &client.account().root().verifying_key())
                .ok()
                .flatten()
                .map(|(v, _, _)| v);
            let version = client
                .advance_profile_version(cur)
                .unwrap_or_else(|_| die("profile version overflow"));
            // 永続化規律: 公開前にローカル版を保存し、クラッシュ時の同版別内容署名を防ぐ。
            save_client(path, pass, &client, &entropy);
            client
                .publish_profile(&mut conn, name, bio, version, now(), now() + OBJECT_TTL_SECS)
                .unwrap_or_else(|e| die(&format!("profile publish failed: {e:?}")));
            println!("profile published: name={name} version={version}");
            // アカウント ID だけで見つけてもらえるよう、ルート鍵も公開(期限を延長)する。
            // プロフィールの公開とは独立した付加的な手順なので、失敗は警告に留める。
            if let Err(e) = client.publish_root_key(&mut conn, now(), now() + OBJECT_TTL_SECS) {
                eprintln!("warning: root key publish failed ({e:?}); discovery by account id may not work");
            }
            // 投稿の検証には端末リストが必要。ノードの現行版を観測して +1 で公開する
            // (CLI は端末リストの版をローカル管理しない簡易方式。観測失敗時は 1)。
            let dl_version = Client::fetch_device_list(&mut conn, &aid, &client.account().root().verifying_key())
                .ok()
                .flatten()
                .map(|l| l.version + 1)
                .unwrap_or(1);
            if let Err(e) = client.publish_device_list(&mut conn, dl_version, now(), OBJECT_TTL_SECS, now() + OBJECT_TTL_SECS) {
                eprintln!("warning: device list publish failed ({e:?}); posts may not verify");
            }
        }
        "read-profile" => {
            require_args(&args, 5, "read-profile <node> <account-hex> <rootvk-hex>");
            let (addr, acct_hex, vk_hex) = (&args[2], &args[3], &args[4]);
            let mut conn = connect_node(addr);
            let account: [u8; 32] = unhex(acct_hex)
                .unwrap_or_else(|e| die(e))
                .try_into()
                .unwrap_or_else(|_| die("bad account hex"));
            let vk_bytes = unhex(vk_hex).unwrap_or_else(|e| die(e));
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
            require_args(&args, 6, "post <vault> <pass> <node> <text>");
            let (path, pass, addr, text) = (&args[2], &args[3], &args[4], &args[5]);
            let _vault_lock = lock_vault(path);
            let (mut client, entropy) = load_client(path, pass);
            let mut conn = connect_node(addr);
            let aid = client.account().account_id();
            let dev = client.account().device().device_id();
            // 連番はフィード状態の export から。
            let (seq, _) = client.feed_sequence();
            let bytes = client
                .publish_post(text, "public", now())
                .unwrap_or_else(|e| die(&format!("post: {e:?}")));
            // 永続化規律: 前進したフィード連鎖(連番・直前ハッシュ)を配布の前に
            // 保存する。逆順だと配布後のクラッシュで同じ連番を別内容で再発行し、
            // フォロワーから分岐として拒否される。
            save_client(path, pass, &client, &entropy);
            Client::distribute_post(&mut conn, &aid, &dev, seq, &bytes, now() + OBJECT_TTL_SECS)
                .unwrap_or_else(|e| die(&format!("post distribute failed: {e:?}")));
            println!("post published (seq {seq}) and distributed to node");
            // 発見用のルート鍵の期限も延ばす(付加的な手順なので失敗は警告に留める)。
            if let Err(e) = client.publish_root_key(&mut conn, now(), now() + OBJECT_TTL_SECS) {
                eprintln!("warning: root key publish failed ({e:?}); discovery by account id may not work");
            }
        }
        "read-posts" => {
            require_args(&args, 5, "read-posts <node> <account-hex> <rootvk-hex>");
            let (addr, acct_hex, vk_hex) = (&args[2], &args[3], &args[4]);
            let mut conn = connect_node(addr);
            let account: [u8; 32] = unhex(acct_hex)
                .unwrap_or_else(|e| die(e))
                .try_into()
                .unwrap_or_else(|_| die("bad account hex"));
            let vk_bytes = unhex(vk_hex).unwrap_or_else(|e| die(e));
            let root_vk = HybridVerifyingKey::from_bytes(&vk_bytes).unwrap_or_else(|_| die("bad root vk"));
            let list = Client::fetch_device_list(&mut conn, &account, &root_vk)
                .unwrap_or_else(|e| die(&format!("device list fetch/verify failed: {e:?}")))
                .unwrap_or_else(|| die("no device list published for account"));
            let mut device_vks: std::collections::HashMap<[u8; 16], HybridVerifyingKey> = list
                .devices
                .iter()
                .filter_map(|d| {
                    HybridVerifyingKey::from_bytes(&d.verify_key)
                        .ok()
                        .map(|vk| (d.device_id, vk))
                })
                .collect();
            for r in &list.retired_devices {
                if let Ok(vk) = HybridVerifyingKey::from_bytes(&r.verify_key) {
                    device_vks.entry(r.device_id).or_insert(vk);
                }
            }
            let mut verifier = kamelio_client::feed::FeedVerifier::new();
            verifier.update_device_list(list);
            let posts = Client::fetch_post_objects(&mut conn, &account)
                .unwrap_or_else(|e| die(&format!("fetch failed: {e:?}")));
            let mut parsed = Vec::new();
            for (_, _, bytes) in &posts {
                if let Ok(obj) =
                    kamelio_core::objects::SignedObject::<kamelio_core::objects::PublicPost>::decode_envelope(bytes)
                {
                    parsed.push(obj);
                }
            }
            parsed.sort_by_key(|o| o.payload.device_sequence);
            let t = now();
            let mut verified = 0;
            for obj in &parsed {
                let Some(dev_vk) = device_vks.get(&obj.payload.device_id) else {
                    eprintln!("(unknown or revoked device — skipped)");
                    continue;
                };
                match verifier.verify(obj, dev_vk, t) {
                    kamelio_client::feed::PostVerdict::Valid => {
                        println!("[seq {}] {}", obj.payload.device_sequence, obj.payload.content);
                        verified += 1;
                    }
                    kamelio_client::feed::PostVerdict::Buffered { gap } => {
                        eprintln!("(seq {} buffered: missing {gap} preceding post(s))", obj.payload.device_sequence);
                    }
                    kamelio_client::feed::PostVerdict::Duplicate => {}
                    kamelio_client::feed::PostVerdict::Invalid(reason) => {
                        eprintln!("(invalid post skipped: {reason})");
                    }
                }
            }
            println!("{verified} verified post(s)");
        }
        other => die(&format!("unknown command: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_replaces_and_leaves_no_temp() {
        let dir = std::env::temp_dir().join(format!(
            "kamelio-cli-test-{}",
            hex(&kamelio_crypto::rng::random_bytes::<8>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.bin");
        let p = path.to_str().unwrap();
        write_atomic(p, b"first").unwrap();
        write_atomic(p, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        // 一時ファイルが残らない。
        let leftovers = std::fs::read_dir(&dir)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != "vault.bin")
            .count();
        assert_eq!(leftovers, 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn vault_lock_is_exclusive_across_handles() {
        let dir = std::env::temp_dir().join(format!(
            "kamelio-cli-lock-test-{}",
            hex(&kamelio_crypto::rng::random_bytes::<8>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.bin");
        let p = path.to_str().unwrap();
        let lock_path = format!("{p}.lock");
        let first = lock_vault(p);
        let probe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(probe.try_lock().is_err(), "second handle must not acquire lock");
        drop(first);
        assert!(probe.try_lock().is_ok(), "lock must be released on drop");
        drop(probe);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
