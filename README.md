# kamelio

**Privacy is yours.**
**あなたのアカウント。あなたのデータ。あなたの自由。**

kamelio は、特定の企業や運営者に依存せず、利用者どうしが直接つながる分散型 P2P SNS です。
投稿・タイムライン・フォロー・返信・DM・グループチャットなど、一般的な SNS と同じ操作感を提供しながら、通信内容・アカウントの管理権・個人データを利用者自身が管理することを目指します。

> **現在の状態**: ブラウザ版が [kamelio.top](https://kamelio.top) で公開中です(インストール不要・
> アカウント作成だけで使えます)。投稿・フォロー・返信・引用・リポスト・いいね・ブックマーク・
> ミュート・リスト・検索・「みんなの投稿」、DM(ポスト量子 E2EE)・グループチャット・
> 分散モデレーションが動作しています。Windows 向けデスクトップアプリ(自動更新つき)も
> 配布中。仕様の正本は [docs/overview.md](docs/overview.md)(概要書 v2.0)と
> [docs/spec/](docs/spec/) です。

## リポジトリ構成

```
docs/               概要書・プロトコル仕様・設計決定記録(ADR)
crates/
  kamelio-cbor      Deterministic CBOR コーデック（署名対象の正規化エンコード）
  kamelio-crypto    暗号プリミティブ（Camellia-256/GCM, HKDF, X25519, Ed25519, ML-KEM, ML-DSA 等）
  kamelio-core      アカウント・鍵階層・プレキー・リカバリーフレーズ・Vault・署名オブジェクト
  kamelio-session   初回鍵合意（KIKA v1）とセッション（Double Ratchet 部）
  kamelio-delivery  配送層（メールボックスノードの保管・認証ロジック）
  kamelio-client    クライアント状態機械（セッション管理・送受信・フィード検証・永続化）
  kamelio-net       TCP トランスポートとワイヤプロトコル v1
  kamelio-node      デプロイ可能なメールボックスノードサーバー（バイナリ）
  kamelio-cli       デモ CLI（アカウント作成〜E2EE 送受信の実証）
  kamelio-tor       Tor トランスポート（通信モード・ポリシー・内蔵 Arti 統合）
  kamelio-group     グループメッセージング（Sender Keys + Camellia-256/GCM）
ui/               アプリ(Tauri/React — デスクトップ・Android・ブラウザ版で共有)
deploy/           公式ノードのセットアップ・更新スクリプト
```

## デモ（実際に動かす）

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

# ボブが受信・復号(ケイパビリティ証明で認証)
kamelio fetch bob.vault pass-b 127.0.0.1:9711
# => [seq 0] hello bob
```

セッション確立後のメッセージは Double Ratchet で小さくなります
（初回 ~8.8KB → 以降 ~180B）。コンタクトカードは概要書 §7.2 の
destinations 相当で、帯域外で交換する前提です。

### SNS 配布(§7.2/§19.1)

プロフィール・プレキーバンドル・公開投稿はノードの版管理オブジェクト
ストアに公開でき、コンタクトカードなしで初回コンタクトが可能です:

```sh
# プロフィール公開(版は自動で現在値+1)
kamelio profile alice.vault pass-a 127.0.0.1:9711 "Alice" "bio"
# 公開投稿(ハッシュ連鎖つき)
kamelio post alice.vault pass-a 127.0.0.1:9711 "hello world"
# 検証つき取得(署名が正しければ表示、不正なら失敗)
kamelio id alice.vault pass-a          # account / root-vk / dev-vk を表示
kamelio read-profile 127.0.0.1:9711 <account-hex> <rootvk-hex>
kamelio read-posts 127.0.0.1:9711 <account-hex> <devvk-hex>
```

ノードは版の単調増加を強制し(巻き戻し差し替えを配布層で拒否)、
取得側は必ず署名を検証します。ノードは配管であり、信用しません。

## ノードの自動発見(ピア交換)

BitTorrent の PEX と同じ方式で、ノードのアドレスはネットワーク内を
自律的に伝播します。ノード同士は `--gossip-interval`(既定 300 秒)ごとに
既知ピアへ接続してアドレスを交換し、クライアントも接続先ノードに
自分の知るノードを告知し、相手の一覧を持ち帰ります。

- ノード運用者は `--advertise` で公開アドレスを告知し、`--seed` で
  既知のノードを教えるとネットワークに素早く参加できます
- アプリは接続できたノードから自動的に新しいノードを学び、到達確認できた
  ものだけを Vault に保存して配布・受け取りに使います(設定画面で確認可)
- 初期状態の足がかりとして、アプリのデータディレクトリの `seeds.txt`
  (1 行 1 アドレス)も読み込まれます
- 公式標準ノードはバイナリに焼き込まれ(`BUILTIN_SEEDS`)、利用者は
  何も設定しなくてもネットワークに参加できます。運用方法は
  [docs/official-node.md](docs/official-node.md) を参照

内容はベストエフォート(可用性レベル)です。悪意あるノードが嘘のアドレスを
教えることはできますが、オブジェクトの真正性はすべてクライアント側の
暗号検証で閉じるため、偽のノードが内容を偽造することはできません。

## NAT の内側からノードを運用する(オニオンサービス)

`--onion` を付けると、ノードは Tor オニオンサービスとしても公開されます。
オニオンサービスは外向き接続だけで成立するため、**ポート開放なし・
NAT の内側からでも**ノードを運用でき、ホストの IP アドレスは Tor 網に
隠れます(概要書 §5/§10 の要件に適合)。

```
cargo run -p kamelio-node --release --features onion --   --onion mynode        # clearnet リスナなしの Tor 専用ノード

cargo run -p kamelio-node --release --features onion --   0.0.0.0:9393 --onion mynode --advertise your-node.example.com:9393
  # clearnet と onion の両方で公開(--advertise がなければ
  #  .onion アドレスが告知アドレスになる)
```

- `.onion` アドレスは起動時に表示され、ピアテーブルを通じてネットワークに
  自動伝播します(PEX)。利用者側のアプリは `.onion` ノードへ内蔵 Tor で
  接続するため、利用者側の設定は不要です
- サービス鍵は arti のキーストア(プラットフォームのデータディレクトリ)に
  保存されるため、同じマシン・同じニックネームで起動する限り再起動後も
  アドレスは変わりません
- ディスクリプタが Tor 網に浸透するまで初回は数十秒〜数分かかります
- `--state <ファイル>` を付けると、預かった暗号文・登録・公開オブジェクトを
  ファイルに保存し、再起動後も期限内のものを引き継ぎます。ファイルには
  メールボックスの鍵(ケイパビリティ)が含まれるため、本人だけが読める場所に
  置いてください(アプリからノードにした場合は自動で保存されます)

### アプリからノードになる(より手軽な方法)

GUI アプリの設定にある「このアプリをノードにする」をオンにするだけでも
同じことができます。オニオンサービスとして公開されるためポート開放は
不要で、IP アドレスも公開されません。アプリを開いている間、メッセージの
保管と受け渡しを仲介します(内容はすべて E2EE で読めません)。公開された
アドレスは PEX でネットワークに自動伝播します。

タイムラインは端末リスト(§17)の配布と連鎖検証(§19.3)まで統合
されています。フォロー中アカウントの投稿は署名・ハッシュ連鎖を
検証し、なりすましや連鎖に入らない投稿は自動的に除外されます。


## アプリ(Tauri 版)の動かし方

```
# 1. ノードを立てる(別マシンでもよい)
cargo run -p kamelio-node --release -- 0.0.0.0:9393   --advertise your-node.example.com:9393   --seed other-node.example.com:9393

# 2. アプリを起動
cd ui && npm install && npm run tauri dev
```

アプリ内の操作手順:

1. アカウントを作成し、回復フレーズを安全に保管する
2. 設定 → ノード に `<ホスト>:9393` を追加(メールボックスが自動登録される)
3. 設定 → 公開プロフィール で表示名を公開する
4. メッセージ → 「アカウント ID で連絡先を追加」に相手のアカウント ID
   (設定またはプロフィール画面の 64 桁 hex)を入力する
5. 会話を開いて送信(15 秒間隔で自動受信)。ホームからの公開投稿も
   同じノード経由で配布される

複数ノード(2〜3 か所)を設定すると、1 か所が落ちても送受信が継続する。

## ビルドとテスト

```
cargo build
cargo test --workspace
```

## ドキュメント

- [docs/overview.md](docs/overview.md) — kamelio 概要書 v2.0（設計の正本）
- [docs/spec/crypto-suite.md](docs/spec/crypto-suite.md) — 暗号スイート v1
- [docs/spec/data-format.md](docs/spec/data-format.md) — Deterministic CBOR と署名オブジェクト形式
- [docs/spec/key-hierarchy.md](docs/spec/key-hierarchy.md) — 鍵階層・リカバリー・プレキー
- [docs/spec/session.md](docs/spec/session.md) — KIKA v1 + Double Ratchet
- [docs/spec/mailbox.md](docs/spec/mailbox.md) — 端末別メールボックス認証
- [docs/spec/tor-transport.md](docs/spec/tor-transport.md) — Tor トランスポート・通信モード(§5/§6/§10)
- [docs/adr/](docs/adr/) — 設計決定記録

## ライセンス

Copyright (C) 2026 kamelio プロジェクト

[GNU Affero General Public License v3.0](LICENSE)(AGPL-3.0)です。
概要書 §27.2 の方針に従い、依存ライブラリ(Rust 500+・npm 180+ — すべて
MIT・Apache-2.0・BSD・ISC・CC0 系)との両立を確認のうえ決定しました。
改造してネットワークサービスとして公開する場合も、ソースの開示が必要です。
