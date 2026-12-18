# kamelio

分散型の P2P SNS です。アカウントや投稿を特定企業のサーバーに置かず、利用者どうしで直接やり取りします。DM とグループチャットはポスト量子暗号を含むエンドツーエンド暗号化（Camellia-256/GCM + X25519/ML-KEM-1024 + Ed25519/ML-DSA-65）で保護され、中継ノードからは中身を読めません。

- ブラウザ版: https://kamelio.top
- 紹介ページ: https://kamelio.top/lp.html
- デスクトップ版（Windows / Linux、レガシー）: https://kamelio.top/updates/ — 今後の開発はブラウザ版に集中しています。既存のデスクトップ版はプロトコル互換でそのまま使えます

設計の概要は [docs/overview.md](docs/overview.md)、プロトコル仕様は [docs/spec/](docs/spec/)、設計判断の記録は [docs/adr/](docs/adr/) に置いています。

## ざっくりした仕組み

- 投稿・プロフィール・端末リストはすべて利用者の鍵で署名します。受け手側で検証するため、中継ノードによる改ざんや古いデータへの差し替えは通りません。
- ノードは暗号文の一時保管と受け渡しだけを担います。ノード同士が BitTorrent の PEX に近い方式でアドレスを教え合うため、特定の 1 台が落ちても通信は続きます。
- ノードは専用ソフト `kamelio-node` で運用します。常時稼働できるサーバー（VPS など）の clearnet アドレスで公開してください。Tor（.onion）経由の接続・公開は 2026-12 に廃止しました。

## ディレクトリ構成

| パス | 内容 |
| --- | --- |
| `crates/kamelio-cbor` | 署名対象を正規化する Deterministic CBOR コーデック |
| `crates/kamelio-crypto` | Camellia-256/GCM、HKDF、X25519、Ed25519、ML-KEM、ML-DSA などの暗号プリミティブ |
| `crates/kamelio-core` | アカウント、鍵階層、プレキー、リカバリーフレーズ、Vault、署名付きオブジェクト |
| `crates/kamelio-session` | 初回鍵合意（KIKA）と Double Ratchet セッション |
| `crates/kamelio-group` | Sender Keys ベースのグループ暗号 |
| `crates/kamelio-delivery` | メールボックスノードの保管・認証・ジャーナル永続化 |
| `crates/kamelio-net` | TCP トランスポートとワイヤプロトコル |
| `crates/kamelio-tor` | アドレス分類と通信モード（旧 Tor トランスポート。Arti 依存は削除済み） |
| `crates/kamelio-client` | クライアント状態機械（セッション、送受信、タイムライン検証、モデレーション） |
| `crates/kamelio-node` | スタンドアロンのノードサーバー |
| `crates/kamelio-cli` | 動作確認用の CLI クライアント |
| `ui/` | Tauri / React アプリ本体（デスクトップ・Android・WebAssembly 版で共通） |
| `deploy/` | 公式ノードのセットアップおよび更新スクリプト |
| `docs/` | 概要書、仕様書、ADR、監査記録 |

## ローカルで試す

### アプリを起動する

公式ノードのアドレスが組み込まれているため、そのままアカウントを作って送受信できます。

```sh
cd ui
npm install
npm run dev:web   # ブラウザ版(http://localhost:1420 などに表示)
```

デスクトップ(Tauri)版で確認する場合は `npm run tauri dev` です。

手元のローカルノードに繋ぎたい場合は、アプリ内の「設定 → ネットワーク」から `<IP>:9393` を追加してください。ノードを 2〜3 か所登録しておくと、1 台止まっても使い続けられます。

### CLI で E2EE 送受信を試す

`cargo build -p kamelio-cli` で `target/debug/kamelio` をビルドしたあと、ローカルノード経由で送受信を確認できます。

```sh
# ローカルノードを起動
cargo run -p kamelio-node -- 127.0.0.1:9711 &

# 2 つアカウントを作成（リカバリーフレーズが一度だけ表示されます）
kamelio init alice.vault pass-a
kamelio init bob.vault pass-b

# bob がメールボックスを登録してコンタクトカードを書き出す
kamelio register bob.vault pass-b 127.0.0.1:9711
kamelio card bob.vault pass-b 127.0.0.1:9711 bob.card

# alice から暗号化して送信（初回は KIKA で約 8.8KB、セッション確立後は約 180B）
kamelio send alice.vault pass-a bob.card "hello bob"

# bob 側で受信・復号
kamelio fetch bob.vault pass-b 127.0.0.1:9711
# => [seq 0] hello bob
```

プロフィールとプレキーを公開しておけば、コンタクトカードを使わずアカウント ID だけで通信を始めることもできます。

```sh
kamelio profile alice.vault pass-a 127.0.0.1:9711 "Alice" "bio"
kamelio post alice.vault pass-a 127.0.0.1:9711 "hello world"
kamelio id alice.vault pass-a
kamelio read-profile 127.0.0.1:9711 <account-hex> <rootvk-hex>
kamelio read-posts 127.0.0.1:9711 <account-hex> <devvk-hex>
```

## 自分でノードを立てる

`kamelio-node` を直接動かします。アプリ内蔵のノード機能および Tor（.onion）公開は 2026-12 に廃止したため、ノードはサーバー上の clearnet アドレスで運用してください。

```sh
cargo run -p kamelio-node --release -- \
  0.0.0.0:9393 \
  --advertise <外部から到達できるIP>:9393 \
  --seed 168.138.222.165:9393 \
  --state /var/lib/kamelio/node-journal.bin
```

- `--state`: 預かった暗号文や公開オブジェクトを保存し、再起動後に引き継ぎます。メールボックスの認証鍵を含むため、アクセス権を絞った場所に置いてください。
- `--seed 168.138.222.165:9393`: 公式ノードをシードとして指定します。公開ネットワークに参加する場合は指定してください。指定しないと他のノードとゴシップされず、アプリの自動発見（PEX）でノード一覧に追加されません（clearnet の IP:port のみ）。
- `--onion` と `.onion` アドレスは廃止しました（指定するとエラーで終了します）。

VPS での詳しい運用手順は [docs/official-node.md](docs/official-node.md) にまとめています。

## ビルドとテスト

```sh
cargo build
cargo test --workspace
```

## ライセンス

Copyright (C) 2026 kamelio プロジェクト

[GNU Affero General Public License v3.0](LICENSE)（AGPL-3.0）のもとで公開しています。改変してネットワークサービスとして提供する場合もソースコードの開示が必要です。
