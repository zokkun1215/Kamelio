# 公式標準ノードの運用ガイド

アプリに焼き込む公式シードノードの立て方。1 台でもネットワークは成立しますが、
2〜3 台を別々の環境に置くと最初の冗長性が生まれます。

## 稼働中の公式ノード

> アプリの `BUILTIN_SEEDS` には 1 台目に加えて `34.4.210.94:9393`・`220.145.130.173:9393` を
> 2026-12-29 に追加済み(計 3 件)。1 台目が落ちた場合の代替接続先としても使われます。

### 1 台目(2026-12-06 稼働開始)

| 項目 | 値 |
|---|---|
| clearnet | `168.138.222.165:9393` |
| 環境 | Oracle Cloud(Always Free)— [deploy-oracle.md](deploy-oracle.md) の手順で構築 |
| 有効な機能 | `--state` 永続化・`--deny-list`・`--register-pow 20`・ブラウザ版配信とゲートウェイ(`--web-root` / `--gateway`)・音声スペース(`--space-*`)。最新の構成は [deploy-browser.md](deploy-browser.md)・[spaces.md](spaces.md) を参照 |

- アプリの `BUILTIN_SEEDS` に clearnet アドレスを焼き込み済み(2026-12-06。onion は
  2026-12 の廃止に伴い削除)。
  疎通確認済み(`cargo run -p kamelio-net --example listnodes -- 168.138.222.165:9393` で応答あり)
- **`--register-pow 20` が有効なため、PoW 非対応の古いアプリはこのノードに
  メールボックスを登録できません**。配布するアプリは PoW 対応版(2026-12-05 以降)であること
- バックアップ対象: `/var/lib/kamelio`(ジャーナルを含む。**秘密として扱う**。
  失うと預かり物が失われる)
- 2 台目以降を立てる場合は `sudo bash deploy/setup-ubuntu.sh <予約IP> 168.138.222.165:9393` で
  ピア網に参加する
- 運用上の注意(削除要請・更新手順など)は [deploy-oracle.md](deploy-oracle.md) §6・
  [update-node.md](update-node.md)、管理 GUI とノード個別情報は [node-admin.md](node-admin.md) を参照

### 追加の組み込みシード(2026-12-29)

1 台目が落ちた場合の代替として、ユーザーが用意した次のノードも `BUILTIN_SEEDS` に
追加しています(既定の 1 台目はそのまま先頭に残しています)。

| アドレス | 公開されている情報(2026-12-29 時点) |
|---|---|
| `34.4.210.94:9393` | `objget` あり(`/obj/` GET 配信対応)。`gateway` なし |
| `220.145.130.173:9393` | ノード名 `dekka-node`(運営者 `dekka-chan`)・`--register-pow 20`・`objget` あり・`gateway` なし |

これらは公式プロジェクトが管理するサーバーではなく、ユーザー提供のノードです。
アドレスが変わったり停止したりした場合は、新しいリリースで `BUILTIN_SEEDS` を
更新するか、利用者側で設定ノードを追加して対応します。

> **Oracle Cloud(Always Free)で立てる場合は [deploy-oracle.md](deploy-oracle.md) の
> 手順とスクリプト(`deploy/`)を使ってください。** 以下は一般的な説明です。
>
> 注意: アプリのシード(`BUILTIN_SEEDS`)は **IP アドレスのみ** 有効です
> (DNS 名には接続しない設計。`.onion` は 2026-12 に廃止)。また現在のノードは
> `--state` で保管内容を永続化でき、`--deny-list` で公開物の配信を拒否できます。

## 必要なもの

- 常時起動のサーバー(VPS など。固定 IP。ブラウザ版を HTTPS で併設する場合はドメインも必要)
- 開放する TCP ポート(既定例では 9393)
- Rust ツールチェイン(rustup)

## セットアップ(Linux + systemd の例)

```sh
# 1. ビルド
git clone <このリポジトリ> && cd kamelio
cargo build --release -p kamelio-node
sudo install -m755 target/release/kamelio-node /usr/local/bin/

# 2. 専用ユーザーとユニット
sudo useradd -r -s /usr/sbin/nologin kamelio || true
sudo install -d -m 0700 -o kamelio -g kamelio /var/lib/kamelio
sudo tee /etc/systemd/system/kamelio-node.service <<EOF
[Unit]
Description=kamelio mailbox node
After=network-online.target
Wants=network-online.target

[Service]
User=kamelio
# --advertise には外部から到達できる IP アドレスを書く(アプリは DNS 名に接続しない)。
# 2 台目以降は --seed で既存の公式ノードを教えると PEX 網にすぐ参加する。
ExecStart=/usr/local/bin/kamelio-node 0.0.0.0:9393 --advertise 203.0.113.10:9393 --state /var/lib/kamelio/node-journal.bin
Restart=always
RestartSec=5
# ノードは暗号文の保管だけを行う。--state を付けると保管内容を永続化し、
# 再起動しても期限内のものは残る(付けないとメモリ内のみ)。

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl enable --now kamelio-node

# 3. ファイアウォールで 9393/tcp を開放
sudo ufw allow 9393/tcp
```

上のユニットは最小構成の例です。現在の公式・参加ノード向けの推奨ユニット
([deploy/kamelio-node.service](../deploy/kamelio-node.service))は `--deny-list`・
`--register-pow 20`・systemd の堅牢化・メモリ上限を含み、`deploy/setup-ubuntu.sh` が
署名済みリリースの自動更新タイマーもインストールして既定で有効にします。
ブラウザ版の配信・音声スペース・管理 GUI を有効にする手順はそれぞれ
[deploy-browser.md](deploy-browser.md)・[spaces.md](spaces.md)・[node-admin.md](node-admin.md)
を参照してください。

## 動作確認

```sh
# サーバー上または手元のマシンで(リポジトリの example を使用)
cargo run -p kamelio-net --example listnodes -- 203.0.113.10:9393
# "0 peers" 以上で応答が返ればプロトコルは生きている
```

## アプリへの組み込み

動くノードのアドレスを `ui/src-tauri/src/engine.rs` の `BUILTIN_SEEDS` に追加:

```rust
const BUILTIN_SEEDS: &[&str] = &[
    "203.0.113.10:9393",
];
```

インストーラをビルドし直す(`ui` で `npm run tauri build`)と、
利用者は何も設定しなくても自動的に公式ノードに接続します。

## 運用上の注意

- 公式ノードは信頼の根拠ではありません。kamelio のオブジェクトはすべて
  クライアント側で暗号検証されるため、ノードが悪意を持っても内容の
  偽造はできません。公式ノードの役割は可用性と初期発見だけです
- 複数台を運用する場合、互いに `--seed` で指し合わせると、一方が落ちても
  ピアテーブルが育ち、利用者は自動的に他ノードを発見します
- Tor オニオンサービスとしての公開は 2026-12 に廃止しました(`--onion` は拒否され、
  アプリも .onion アドレスには接続しません)
