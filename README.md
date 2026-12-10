# kamelio

**Privacy is yours.**
**あなたのアカウント。あなたのデータ。あなたの自由。**

kamelio は分散型の P2P SNS です。運営者のサーバーに投稿やアカウントを預けるのではなく、
利用者どうしが直接つながります。DM とグループチャットはポスト量子暗号を含む
エンドツーエンド暗号化で、中継するノードにも内容は読めません。

ブラウザ版を [kamelio.top](https://kamelio.top) で公開しています。アカウントを作れば
すぐ使えます。Windows 向けデスクトップアプリ(自動更新つき)も
[ダウンロードページ](https://kamelio.top/updates/) で配布中です。

設計の正本は [docs/overview.md](docs/overview.md)(概要書)で、プロトコルの細部は
[docs/spec/](docs/spec/) にあります。

## 仕組み

ノードは暗号文の保管と受け渡しだけを行う配管で、信用はしません。投稿・プロフィール・
端末リストはすべて利用者の鍵で署名され、改ざんや巻き戻しの差し替えは受け取る側の
検証で弾かれます。ノード同士は BitTorrent の PEX と同じ方式でアドレスを交換するので、
誰か 1 台が止まってもネットワークは続きます。

常時起動のサーバーがなくてもノードは運用できます。アプリの設定で
「このアプリをノードにする」をオンにすると、Tor オニオンサービスとして公開されるため
ポート開放は不要で、IP アドレスも公開されません。

## リポジトリ構成

```
docs/               概要書・プロトコル仕様・設計決定記録(ADR)
crates/
  kamelio-cbor      Deterministic CBOR コーデック(署名対象の正規化エンコード)
  kamelio-crypto    暗号プリミティブ(Camellia-256/GCM, HKDF, X25519, Ed25519, ML-KEM, ML-DSA 等)
  kamelio-core      アカウント・鍵階層・プレキー・リカバリーフレーズ・Vault・署名オブジェクト
  kamelio-session   初回鍵合意(KIKA)とセッション(Double Ratchet 部)
  kamelio-delivery  配送層(メールボックスノードの保管・認証ロジック)
  kamelio-client    クライアント状態機械(セッション管理・送受信・フィード検証・永続化)
  kamelio-net       TCP トランスポートとワイヤプロトコル
  kamelio-node      デプロイ可能なメールボックスノードサーバー(バイナリ)
  kamelio-cli       デモ CLI(アカウント作成〜E2EE 送受信の実証)
  kamelio-tor       Tor トランスポート(通信モード・ポリシー・内蔵 Arti 統合)
  kamelio-group     グループメッセージング(Sender Keys + Camellia-256/GCM)
ui/               アプリ(Tauri/React — デスクトップ・Android・ブラウザ版で共有)
deploy/           公式ノードのセットアップ・更新スクリプト
```

## デモを動かす

まず CLI をビルドします(`cargo build -p kamelio-cli` で `target/debug/kamelio` が生成されます)。

```sh
# ノードを起動
cargo run -p kamelio-node -- 127.0.0.1:9711 &

# アリスとボブのアカウント作成(リカバリーフレーズが一度だけ表示される)
kamelio init alice.vault pass-a
kamelio init bob.vault pass-b

# ボブがメールボックスを登録し、コンタクトカードを配布
kamelio register bob.vault pass-b 127.0.0.1:9711
kamelio card bob.vault pass-b 127.0.0.1:9711 bob.card

# アリスがボブのカードを使って送信(KIKA 初回鍵合意 + 暗号化)
kamelio send alice.vault pass-a bob.card "hello bob"

# ボブが受信・復号
kamelio fetch bob.vault pass-b 127.0.0.1:9711
# => [seq 0] hello bob
```

セッション確立後のメッセージは Double Ratchet で小さくなります(初回 ~8.8KB → 以降 ~180B)。
コンタクトカードは帯域外で交換する前提ですが、プロフィールとプレキーをノードに
公開しておけば、カードなしでアカウント ID だけからコンタクトを始められます:

```sh
kamelio profile alice.vault pass-a 127.0.0.1:9711 "Alice" "bio"
kamelio post alice.vault pass-a 127.0.0.1:9711 "hello world"
kamelio id alice.vault pass-a          # account / root-vk / dev-vk を表示
kamelio read-profile 127.0.0.1:9711 <account-hex> <rootvk-hex>
kamelio read-posts 127.0.0.1:9711 <account-hex> <devvk-hex>
```

## ノードを立てる

手軽なのはアプリからで、設定画面のトグル 1 つです。常時稼働のノードを VPS に立てるなら:

```sh
cargo run -p kamelio-node --release --features onion -- \
  0.0.0.0:9393 --onion mynode --advertise <外部から到達できるIP>:9393 \
  --state /var/lib/kamelio/node-journal.bin
```

- `--onion` を付けると Tor オニオンサービスとしても公開されます。NAT の内側・
  ポート開放なしで運用でき、ホストの IP は Tor 網に隠れます
- `--state` を付けると預かった暗号文や公開オブジェクトをファイルに保存し、
  再起動しても期限内のものを引き継ぎます。ファイルにはメールボックスの鍵が
  含まれるので、本人だけが読める場所に置いてください
- `--seed <他のノード>` を教えるとピア網に早く参加できます。公式ノードの立て方は
  [docs/official-node.md](docs/official-node.md) に詳しく書いています

利用者側の設定は不要で、アプリは公式ノードのアドレスを焼き込んで配布されます。

## アプリの開発

```
cd ui && npm install && npm run tauri dev
```

公式ノードのアドレスが組み込み済みなので、アカウントを作ればそのまま送受信を試せます。
手元で立てたローカルノードを使う場合は、設定 → ノードに `<IP>:9393` または `.onion` アドレスを
追加します。相手のアカウント ID(プロフィール画面の 64 桁 hex)を連絡先に追加すれば
会話を始められます。ノードを 2〜3 か所設定しておくと、1 か所が停止しても送受信は続きます。

## ビルドとテスト

```
cargo build
cargo test --workspace
```

## ドキュメント

- [docs/overview.md](docs/overview.md) — 設計の正本(概要書)
- [docs/spec/](docs/spec/) — 暗号スイート・データ形式・鍵階層・セッション・メールボックス・Tor・モデレーション・投票の各仕様
- [docs/adr/](docs/adr/) — 設計決定記録

## ライセンス

Copyright (C) 2026 kamelio プロジェクト

[GNU Affero General Public License v3.0](LICENSE)(AGPL-3.0)。
改造してネットワークサービスとして公開する場合もソースの開示が必要です。
