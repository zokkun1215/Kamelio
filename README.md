# kamelio

分散型の P2P SNS です。アカウントや投稿を特定企業のサーバーに置かず、利用者どうしがノードを介してやり取りします。DM とグループチャットはポスト量子暗号を含むエンドツーエンド暗号化（Camellia-256/GCM + X25519/ML-KEM-1024 + Ed25519/ML-DSA-65）で保護され、中継ノードからは中身を読めません。

- ブラウザ版: https://kamelio.top
- 紹介ページ: https://kamelio.top/lp.html
- デスクトップ版（Windows / Linux / macOS）: https://kamelio.top/updates/ — ブラウザ版と同じコードベースの軽量クライアントで、自動更新に対応しています
- Android アプリ版: 同じエンジンを使うモバイル版（音声スペースのバックグラウンド再生に対応）

設計の概要は [docs/overview.md](docs/overview.md)、プロトコル仕様は [docs/spec/](docs/spec/)、設計判断の記録は [docs/adr/](docs/adr/) に置いています。

## ざっくりした仕組み

- 投稿・プロフィール・端末リストはすべて利用者の鍵で署名します。受け手側で検証するため、中継ノードによる改ざんや古いデータへの差し替えは通りません。
- ノードは暗号文の一時保管と受け渡しだけを担います。ノード同士が BitTorrent の PEX に近い方式でアドレスを教え合うため、特定の 1 台が落ちても通信は続きます。
- ノードは専用ソフト `kamelio-node` で運用します。常時稼働できるサーバー（VPS など）の clearnet アドレスで公開してください。Tor（.onion）経由の接続・公開は 2026-12 に廃止しました。アプリには3件の組み込みシード（既定の1台目と、ユーザー提供の代替ノード2件）があり、1台が落ちても他のシードから接続を試みます。

## ディレクトリ構成

| パス | 内容 |
| --- | --- |
| `crates/kamelio-cbor` | 署名対象を正規化する Deterministic CBOR コーデック |
| `crates/kamelio-crypto` | Camellia-256/GCM、HKDF、X25519、Ed25519、ML-KEM、ML-DSA などの暗号プリミティブ |
| `crates/kamelio-core` | アカウント、鍵階層、プレキー、リカバリーフレーズ、Vault、署名付きオブジェクト |
| `crates/kamelio-session` | 初回鍵合意（KIKA）と Double Ratchet セッション |
| `crates/kamelio-group` | Sender Keys ベースのグループ暗号 |
| `crates/kamelio-delivery` | メールボックスノードの保管・認証・ジャーナル永続化 |
| `crates/kamelio-net` | TCP/HTTP トランスポートとワイヤプロトコル |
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

プロフィールと投稿を公開できます(メッセージ送信には引き続きコンタクトカードが必要です)。

```sh
kamelio profile alice.vault pass-a 127.0.0.1:9711 "Alice" "bio"
kamelio post alice.vault pass-a 127.0.0.1:9711 "hello world"
kamelio id alice.vault pass-a
kamelio read-profile 127.0.0.1:9711 <account-hex> <rootvk-hex>
kamelio read-posts 127.0.0.1:9711 <account-hex> <devvk-hex>
```

## 自分でノードを立てる

ノード運用の共通基準は [docs/node-operator-policy.md](docs/node-operator-policy.md)（公開ページ: https://kamelio.top/node-policy.html）にまとめています。

`kamelio-node` を直接動かします。アプリ内蔵のノード機能および Tor（.onion）公開は 2026-12 に廃止したため、ノードはサーバー上の clearnet アドレスで運用してください。

```sh
cargo run -p kamelio-node --release -- \
  0.0.0.0:9393 \
  --advertise <外部から到達できるIP>:9393 \
  --seed 168.138.222.165:9393 \
  --state /var/lib/kamelio/node-journal.bin \
  --deny-list /etc/kamelio/deny-list.txt \
  --node-info /etc/kamelio/node-info.json \
  --admin 127.0.0.1:9494
```

- `--state`: 預かった暗号文や公開オブジェクトを保存し、再起動後に引き継ぎます。メールボックスの認証鍵を含むため、アクセス権を絞った場所に置いてください。
- `--seed 168.138.222.165:9393`: 公式ノードをシードとして指定します。公開ネットワークに参加する場合は指定してください。指定しなくても接続クライアントからの告知で徐々に学習しますが、PEX で見つかりやすくするため指定を推奨します（clearnet の IP:port のみ）。
- `--register-pow 20`: 新規メールボックス登録に計算証明（PoW）を要求します（上限 20 ビット。公式ノードは 20 で運用）。古いクライアントは登録できなくなるため、旧版の利用者がいる環境では外せます（既定 0 = 要求しない）。
- `--operator <64桁hex>`: ノード運営者のアカウント ID。`--advertise` と同じアドレスをプロフィールの運営ノードに登録すると、アプリで運営者バッジが付きます。
- `--deny-list`: 運用者が配信を拒否する公開物の一覧。管理 GUI から追加・解除できます。
- `--node-info`: ノード個別情報（運営規約の別紙）の JSON。`/kamelio-node.json` の `operatorInfo` に載り、利用者や管理 GUI から確認できます。
- `--admin`: ローカル管理 GUI（例: `http://127.0.0.1:9494/`）。**ループバック限定**なので、遠隔サーバーでは SSH ポート転送（`ssh -L 9494:127.0.0.1:9494 ...`）で開いてください。モデレーションとノード個別情報を編集できます。
- `--onion` と `.onion` アドレスは廃止しました（指定するとエラーで終了します）。
- ブラウザ版の配信（`--web-root` / `--gateway`）は [docs/deploy-browser.md](docs/deploy-browser.md)、音声スペース（`--space-ws-url` / `--space-api-key` / `--space-api-secret`）は [docs/spaces.md](docs/spaces.md) を参照してください。

- アプリの注意: ノード運用の管理画面（モデレーション・ノード個別情報）は [docs/node-admin.md](docs/node-admin.md) を参照してください。

VPS での詳しい運用手順は [docs/official-node.md](docs/official-node.md)・[docs/deploy-oracle.md](docs/deploy-oracle.md)・[docs/update-node.md](docs/update-node.md) にまとめています。

## 音声スペース（Web 版・Android アプリ版対応・URL参加・E2EE）

Web 版と Android アプリ版で音声スペースを利用できます(デスクトップ版は未対応)。話者はホストを含め最大 5 人、リスナーは最大 30 人。
音声・スペース内チャット・リアクションは WebRTC Insertable Streams E2EE で端末間暗号化し、
中継は LiveKit（SFU）で、復号・ミックス・録音・文字起こしは行いません。ルーム鍵はホストのブラウザで生成し、
招待相手の検証済み端末公開鍵（X25519 + ML-KEM-1024）または共有 URL のリンク鍵へ包んで渡します。
E2EE 非対応ブラウザでは接続せず、E2EE を無効にしたフォールバックはありません。

- **共有 URL で参加**: ホストが入室すると「参加URL」が自動発行されます。URL を知っている人は、
  サインイン後に**リスナー**として参加できます。URL は `#/spaces/<roomId>?link=...&k=...` 形式で、
  リンク鍵 `k` は URL フラグメントにだけ置きノードには送りません。ホストは URL を作り直せます
  （古い URL は無効化。リンク鍵は維持され、接続中の参加者は新しい URL に追従します）。
- **話者参加と挙手**: 話者はアカウント指定の招待リンク、またはリスナーの「挙手して話す」→
  ホストの承認でスピーカーになります（最大 5 人・ホスト含む）。スピーカーは「リスナーに戻る」で自主降格でき、
  ホストは話者の承認/却下・スピーカーのミュート指示・全員ミュート・リスナーへの降格・退出を行えます。
  挙手していないリスナーをホストが「話者に昇格」する場合は、リスナーに同意/拒否のボタンを出して
  同意したときだけスピーカーに切り替えます（ホスト側には同意待ち・取り消しを表示）。
- **共同ホスト**: ホストは参加者を共同ホストにできます。共同ホストは参加者一覧・挙手の承認/却下・
  話者のミュート指示・話者昇格（相手の同意待ち）・リスナー降格を行えます。招待・共有 URL の再発行・
  スペース終了・参加者の退出・共同ホストの付与/取消はホスト専用です。
- **スペース内チャット**: リスナーを含む全ロールが送信可能（最大 1000 書記素/8192 バイト、Enter で送信、
  Shift+Enter で改行）。接続中の参加者だけに届くライブ配信で、サーバーには履歴を保存しません（画面は最大 200 件）。
  同じタブで退出・再入室したときは、ルームがまだ開いていれば、そのタブで前に見ていた履歴を表示します
  （`sessionStorage` に平文で保持、タブ終了・終了時は削除）。
- **カメラ映像**: 話者・ホストはカメラを ON/OFF でき、E2EE(VP8・640×360/15fps・最大300kbps・
  単一レイヤー・既定オフ)でスピーカーカードに映像を表示します。ON 時は映像共有の確認ダイアログを挟みます。
  リスナーは視聴のみ(挙手・昇格後に配信可)。
- **バックグラウンド再生**: スペース参加中は、別タブ・別アプリへ切り替えても音声を再生し続けます
  （Android アプリ版・Android Chrome とデスクトップブラウザ。iOS Safari は E2EE 非対応のため対象外）。OS のメディア通知・
  ロック画面にスペース名と再生/一時停止を表示し、一時停止しても接続とマイクは維持します。
  スペース参加中は自動ロックされず、退出後に通常どおり自動ロックの計時が始まります。
- **ノイズキャンセル**: 話者・ホストはマイク操作横で「標準 / 強め / オフ」を選択可能（端末ローカル保存）。
  標準はブラウザ標準の抑制、強めはブラウザ抑制に加えて端末内の AudioWorklet でハイパス・適応ノイズゲート・
  高域低減を適用、オフは抑制なし（エコーキャンセル・自動音量調整は有効）。処理は E2EE 暗号化前に端末で行います。
- **リアクション**: `❤️ 👏 😂 🎉 🔥` を E2EE のデータストリームで送り、参加者の画面に短く表示します。
- **席と退出**: リスナーは最大 30 人。共有 URL から参加したメンバーは退出すると席が空きます
  （アカウント指定の招待は再入室のため登録を保持）。退出させたアカウントは同じ共有 URL から再参加できませんが、
  別アカウントで URL を開けば再参加できるため、完全に締め出すには退出後に参加 URL も作り直します
  （ホスト画面では退出・招待取消の直後に作り直しを確認します）。
- **退出と終了**: ほかの参加者が退出しても、自分が残っている間はスペースを終了しません。
  自分以外に参加者がいない状態で退出すると、スペースを終了してルームを削除します（ほかの参加者がいる場合の退出はルームを継続）。
  ホストは「スペースを終了」からも終了できます。
- チャット・リアクション・制御メッセージは LiveKit E2EE のデータストリームに加え、ルーム鍵由来の
  用途別サブ鍵でアプリ層にも AEAD 暗号化し、平文注入や巨大ストリームを拒否します。
- 既知の制約: 共有 URL はリンクを知る人が参加・復号できる bearer capability です。ホストのミュート指示・
  降格は協調制御で、退出させない限り古いスピーカー JWT は失効しません。録音・文字起こし・キャプション・
  スケジュール・サーバー保存や別端末共有のチャット履歴は未実装です。詳細は [docs/spaces.md](docs/spaces.md) を参照してください。

```sh
kamelio-node 0.0.0.0:9393 --advertise <IP>:9393 \
  --space-ws-url wss://space.example.com \
  --space-api-key <LIVEKIT_API_KEY> \
  --space-api-secret <LIVEKIT_API_SECRET>
```

構成・API・LiveKit のローカル検証手順・セキュリティ上の前提と残課題は
[docs/spaces.md](docs/spaces.md)、LiveKit 設定例は [deploy/livekit.yaml.example](deploy/livekit.yaml.example)
を参照してください。

2026-12-21 時点の公式ノード（kamelio.top）では音声スペースを有効化済みで、共有 URL 参加・挙手/役割変更・
スペース内チャット・リアクション・参加者アイコンの表示を含む最新版を反映済みです。
Web 版は `https://kamelio.top/#/spaces` から、Chrome / Edge などのブラウザまたは Android アプリ版で利用できます。
シグナリングは `wss://kamelio.top/lk`（Caddy 経由）、LiveKit は同じ VPS 上の systemd サービスとして動きます。
ノードの資格情報は systemd の `EnvironmentFile=/etc/kamelio/space.env`（0600）で渡しています。
本番構成の詳細とファイアウォール上の注意は [docs/spaces.md の「kamelio.top の本番構成」](docs/spaces.md#kameliotop-の本番構成2026-12-21) を参照してください。

## ビルドとテスト

```sh
cargo build
cargo test --workspace
```

## ライセンス

Copyright (C) 2026 kamelio プロジェクト

[GNU Affero General Public License v3.0](LICENSE)（AGPL-3.0）のもとで公開しています。改変してネットワークサービスとして提供する場合もソースコードの開示が必要です。
