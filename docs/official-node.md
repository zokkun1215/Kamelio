# 公式標準ノードの運用ガイド

アプリに焼き込む公式シードノードの立て方。1 台でもネットワークは成立しますが、
2〜3 台を別々の環境に置くと最初の冗長性が生まれます。

## 必要なもの

- 常時起動のサーバー(VPS など。固定 IP またはドメイン)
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
sudo tee /etc/systemd/system/kamelio-node.service <<EOF
[Unit]
Description=kamelio mailbox node
After=network-online.target
Wants=network-online.target

[Service]
User=kamelio
# --advertise には外部から到達できるアドレスを書く(DNS 名推奨)。
# 2 台目以降は --seed で既存の公式ノードを教えると PEX 網にすぐ参加する。
ExecStart=/usr/local/bin/kamelio-node 0.0.0.0:9393     --advertise node1.example.net:9393
Restart=always
RestartSec=5
# ノードは暗号文の保管だけを行う。状態はメモリ内なので、再起動で
# 保管物は消える(利用者側は複数ノードに冗長預け入れする設計)。

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl enable --now kamelio-node

# 3. ファイアウォールで 9393/tcp を開放
sudo ufw allow 9393/tcp
```

## 動作確認

```sh
# サーバー上または手元のマシンで(リポジトリの example を使用)
cargo run -p kamelio-net --example listnodes -- node1.example.net:9393
# "0 peers" 以上で応答が返ればプロトコルは生きている
```

## アプリへの組み込み

動くノードのアドレスを `ui/src-tauri/src/engine.rs` の `BUILTIN_SEEDS` に追加:

```rust
const BUILTIN_SEEDS: &[&str] = &[
    "node1.example.net:9393",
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
- よりプライバシーを高めたい場合、Tor オニオンサービスとして公開する
  運用もプロトコル上は可能です(アプリは .onion アドレスに接続できます)
