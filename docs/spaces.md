# 音声スペース（Web 版限定・招待制・E2EE）

X Spaces のような音声ルームを、**Web 版だけで**提供する MVP の設計と運用手順です。
話者はホストを含め最大 5 人、リスナーは最大 30 人、参加は**招待されたアカウントだけ**に限定します。
音声は WebRTC の Insertable Streams E2EE（`RTCRtpScriptTransform` + WebCrypto、LiveKit の E2EE 実装）で
フレーム暗号化し、SFU（LiveKit）は暗号化フレームを中継するだけで復号・ミックス・録音をしません。

## 全体像

```
ホストのブラウザ                         kamelio-node (既存 HTTP サーバー)              LiveKit SFU
  ルーム鍵(32B)生成 ── 端末鍵でラップ ──▶ /space/rooms/* に暗号文だけ預ける
        │                                                                              ▲
        │  LiveKit 参加トークン(JWT, HS256)を受け取る                                   │ WebRTC (ICE)
        └──────────────── E2EE 有効のまま接続 ─────────────────────────────────────────┘
                                     ▲
招待された人のブラウザ ── 招待トークンで参加 ──┘   署名済みラップ文を検証してルーム鍵を開く
        │
        └────────────── 暗号化された音声フレーム(SFrame/GCM) ─────────────────────────▶ SFU は素通し
```

- **ルーム管理 API** は既存の `kamelio-node` の HTTP ポートに `/space/*` として同居します
  （別プロセス・別ポート不要）。実装は [crates/kamelio-net/src/space.rs](../crates/kamelio-net/src/space.rs)。
- **LiveKit** は別サービス（同梱しません）。ローカルでは Docker、本番は systemd などで起動します。
- **Web 版限定**: ナビゲーションの「スペース」は `runtime() === "web"` のときだけ表示します。
  デスクトップ（Tauri）・Android では表示せず、URL を直接開いても「Web 版でのみ利用できます」と表示します。
- **録音・文字起こし・バックグラウンド再生・Safari/Firefox 対応・フォロー限定の自動判定・
  話者の昇格/降格・遠隔ミュート**はこのスライスには含めていません（後述の残課題）。

## E2EE の仕組み

### 1. ルーム鍵と端末宛てラップ

1. ホストのブラウザが CSPRNG で 32 バイトのルーム鍵を生成します。**平文の鍵はサーバーへ送りません**
   （ノードにも LiveKit にも渡らない。Vault・localStorage・sessionStorage にも平文では書かない）。
2. 招待時に、ホスト端末のエンジン（WASM）が招待相手アカウントの**検証済み端末リスト**をノードから取得し、
   各端末の公開鍵へルーム鍵をラップします（[crates/kamelio-core/src/space.rs](../crates/kamelio-core/src/space.rs)）。
   - 鍵カプセル化: X25519 一時鍵 + ML-KEM-1024 のハイブリッド KEM
   - 鍵導出: HKDF-SHA-256。文脈（ルーム ID・世代・送信者・受信者・宛先端末 ID）を salt と info に束縛
   - ラップ暗号: Camellia-256/GCM（kamelio の AEAD）。AAD に同じ文脈を束縛
   - ラップ文への署名: ホスト端末の Ed25519 + ML-DSA-65（ハイブリッド AND）。署名対象は
     送信者・宛先アカウント・宛先端末・署名端末・暗号文を含む正準文字列
3. ノードはラップ文の形状（長さ・16 進/base64url・ルーム/世代/送信者の一致）だけを検証して預かり、
   招待されたアカウントの参加時に返します。ノードは署名も復号も検証できません（鍵を持たない）。
4. 参加者のエンジンは、ホストの**検証済み端末リスト**で署名端末が現役であることと署名を確かめてから、
   自分の端末秘密鍵（IKX + ML-KEM 秘密鍵）でラップを開きます。

招待リンクに含まれるのは `roomId` と招待トークンだけです。招待トークンはサーバーが見てよい値で、
かつ**招待されたアカウント ID に束縛**されます（別アカウントでは消し込めません）。
ルーム鍵そのものはリンクにも API 応答にも平文では現れません。

### 2. 音声フレームの暗号化

ブラウザの `livekit-client` を次の順で使います（[ui/src/spaceAudio.ts](../ui/src/spaceAudio.ts)）。

```ts
const keyProvider = new ExternalE2EEKeyProvider();
const worker = new E2EEWorker(); // livekit-client/e2ee-worker を Vite の Worker として同梱
const room = new Room({ encryption: { keyProvider, worker } });
await keyProvider.setKey(roomKeyBytes);       // 32 バイトの ArrayBuffer(HKDF)
await room.setE2EEEnabled(true);               // E2EE を有効にせず接続する経路は使わない
await room.connect(wsUrl, livekitToken);
```

- E2EE 非対応ブラウザ（`RTCRtpScriptTransform` / `createEncodedStreams` が無い、WebCrypto が無い）では
  接続前にエラー画面で止めます。E2EE を無効にして接続するフォールバックはありません。
- ルーム鍵はメモリ内（`SpaceAudioSession` と `keyRef`）にだけ保持し、退出・終了・ロックで破棄します。
- LiveKit のサーバーログ上でも公開トラックは `encryption: GCM` として扱われ、SFU は中継のみです。

### 3. 退出・キックと鍵ローテーション

ホストが「退出させる」「招待を取り消す」を行うと、次の順で**新しい世代**へ切り替えます。

1. 残る参加者・招待のアカウント一覧をホスト認証で取得
2. 新しいルーム鍵を生成し、残る全アカウントの端末へラップ（全員ぶん揃わなければローテーションを中止）
3. `POST /space/rooms/:id/rotate` に `epoch = 現在 + 1`、キック対象、ラップ文を送る
   （ノードは 1 回のロック内でキック・招待削除・世代更新・ラップ文の差し替えを確定）
4. 成功したらホストも `keyProvider.setKey(newKey)` へ切り替える

退出させられた側は次の状態ポーリングで `member_invalid` を受け取り、LiveKit から切断して画面を終了します。
仮に改造クライアントが切断を無視して LiveKit に残っても、**新しい世代の鍵は届かず、新しい音声は復号できません**。
旧世代のフレームは残る参加者の鍵では復号できません。

残る参加者は、状態ポーリング（通常 1.5 秒間隔）で `epoch` の変化と新しいラップ文を受け取り、
署名検証 → 復号 → `keyProvider.setKey(newKey)` を行います。切り替え中に旧鍵のフレームで起きる復号失敗は
正常な過渡状態として扱い、生の英語エラーを表示せず、状態確認を即時実行します（短い猶予時間つき）。
同じ世代のラップ文は再送しないため、定常ポーリングの応答は小さく保たれます。
なお鍵更新の瞬間、残る参加者の音声は切り替え完了まで一時的に途切れます（通常は 1 秒前後）。
バックグラウンドのタブではブラウザのタイマー間引きにより切り替えが遅れることがあります。

### 4. ホスト権限

ルーム作成時に一度だけ 32 バイトの `hostKey` を返します。ノードは SHA-256 ハッシュだけを保存し、
招待発行・ローテーション・終了・ホスト入室は `hostKey` が必要です。

- ブラウザは `hostKey` を **sessionStorage** にだけ保存します（タブを閉じると消える）。
- ホストのルーム鍵は、自分の端末宛てにもラップした暗号文（`selfEnvelopes`）として保存し、
  再読み込み時はそれを開いて復元します。開けないほど世代が進んでいる場合は、ホスト権限で
  残る全員へ新しい鍵を配り直して復帰します。
- `hostKey` を失うと管理操作はできなくなりますが、参加者の音声は継続し、ルームは最大 12 時間で消えます。

### 5. 席数と権限

- 話者枠は**ホストを含めて最大 5**。招待時に枠を予約するので、6 人目の話者招待は `speaker_full` で拒否。
- リスナーは最大 30 人。同様に `listener_full` で拒否。
- LiveKit の参加トークン（HS256 JWT）の grant で `canPublish` を話者・ホストだけに与えます。
  リスナーは `canPublish: false` / `canPublishData: false` で、サーバー側でも発言できません。
- 招待は 1 アカウント 1 件。同じアカウントへの再招待は既存の招待を更新します。参加済みの役割変更は
  いったん退出させてから再招待します。

## ノードの起動

```sh
kamelio-node 0.0.0.0:9393 \
  --advertise <公開IP>:9393 \
  --state /var/lib/kamelio/node-journal.bin \
  --space-ws-url wss://space.example.com \
  --space-api-key <LIVEKIT_API_KEY> \
  --space-api-secret <LIVEKIT_API_SECRET>
```

- 3 つの `--space-*` は同時に指定します。1 つだけ・欠けている場合は起動を拒否します。
- `--space-ws-url` はブラウザが接続する LiveKit の WebSocket URL（本番 `wss://`、ローカル検証は `ws://` も可）。
- 指定しない場合、`/space/config` は `{ "enabled": false }` を返し、Web のスペース画面は
  「ノードで有効になっていません」と表示します（他の機能には影響しません）。
- ノードは LiveKit の RoomService を呼びません。LiveKit へは接続せず、トークン署名とラップ文の預かりだけを行います。
- `/kamelio-node.json` への追加フィールドはありません（対応状況は `/space/config` で判定）。

### `/space/*` API の概要

すべて JSON。応答は `Cache-Control: no-store`。本文は最大 1.9 MB（ラップ文用）。

| メソッド・パス | 認証 | 内容 |
|---|---|---|
| `GET /space/config` | なし | 有効/無効、`wsUrl`、上限、鍵ラップ方式 |
| `POST /space/rooms` | なし | ルーム作成。タイトル・ホストアカウント・ホスト名 → `roomId`, `hostKey`, JWT 用情報 |
| `GET /space/rooms/:id` | なし | 公開メタ情報（タイトル・ホスト名・状態・世代） |
| `POST /space/rooms/:id/join-host` | `hostKey` | ホストとして入室し LiveKit JWT を取得 |
| `POST /space/rooms/:id/invites` | `hostKey` | アカウント・役割・表示名・ラップ文 → 招待トークン |
| `POST /space/rooms/:id/join` | 招待トークン + アカウント一致 | 参加。LiveKit JWT、現世代のラップ文を取得 |
| `POST /space/rooms/:id/state` | `memberToken` | 終了・キック・世代更新・自分宛てラップ文の確認 |
| `POST /space/rooms/:id/roster` | `hostKey` | 参加者・招待・席使用状況の一覧 |
| `POST /space/rooms/:id/rotate` | `hostKey` | 世代 +1、キック/招待取消、新世代ラップ文の一括確定 |
| `POST /space/rooms/:id/end` | `hostKey` | ルーム終了 |

ルーム状態はノードのメモリのみ（最大 64 ルーム、TTL 12 時間）。**ノードを再起動すると進行中のルームは消えます**
（参加者は切断され、再作成が必要）。ルーム鍵の機密性はノードの状態に依存しません。

## LiveKit のセットアップ

### ローカル検証（Docker、検証済み）

```sh
docker run -d --name kamelio-livekit-dev \
  -p 127.0.0.1:7880:7880/tcp \
  -p 127.0.0.1:7881:7881/tcp \
  -p 127.0.0.1:7882:7882/udp \
  livekit/livekit-server:v1.9.9 \
  --dev --bind 0.0.0.0 --node-ip 127.0.0.1 \
  --keys "devkey: <32文字以上の開発用シークレット>"
```

同じキー・シークレットと `--space-ws-url ws://127.0.0.1:7880` でノードを起動し、
`npm run build:web` の出力を `--web-root ui/dist-web` で配信します。
Chrome / Edge（`chrome://settings/content/microphone` を許可）で `http://127.0.0.1:<port>/` を開きます。

この構成で次を実機確認済みです（2026-12-20、Chrome headless + フェイクマイク、2 アカウント）:
- ホストがスペース作成 → E2EE 有効で入室 → マイクを publish（LiveKit ログで `encryption: GCM` を確認）
- ホストが相手アカウントへ署名付きラップ文を発行 → 招待リンクを相手が開いて参加
- 双方がマイクを publish し、相互にスピーカーとして表示（双方向音声、復号エラーなし）
- ホストが相手を退出させる → 世代 2 へ鍵更新、退出側は即座に終了画面、旧招待リンクは拒否
- キック後もホストの画面に復号エラーが出ないこと

### 本番（例）

設定例は [deploy/livekit.yaml.example](../deploy/livekit.yaml.example) です。

1. ファイアウォールで公開するもの
   - **TCP 443**（Caddy などで `wss://space.example.com` → `127.0.0.1:7880` に WebSocket リバースプロキシ）
   - **UDP 50000–50100**（設定した RTC ポート範囲）と **TCP 7881**（TCP フォールバック）
   - TURN を有効にする場合は TURN のポート（UDP 3478 / TLS 5349 など）。閉域の利用者には TURN が必要です。
2. Caddy の例（既存の kamelio とは別ホスト名）:

   ```caddy
   space.example.com {
       reverse_proxy 127.0.0.1:7880
   }
   ```

3. LiveKit は **録音・文字起こし・egress・webhook を設定しない**でください。設定しても
   E2EE 有効トラックは復号できないため、クライアント側で E2EE を無効化する抜け道を作らないことが重要です。
4. `keys` の API キー/シークレットはノードの `--space-api-*` と一致させます。シークレットは
   リポジトリに書かず、サーバー上の権限を絞ったファイル（systemd unit 等）で管理してください。
5. `room.max_participants: 35` は SFU 側の保険です。席管理はノードの招待予約とトークン grant で行います。
6. 同一 VPS に LiveKit とノードを同居させる場合、LiveKit は CPU と帯域を別に使います。
   5 話者 × 30 リスナーの音声は小規模（下り合計 数 Mbps 程度）ですが、メモリ・UDP の余裕を確保してください。

### kamelio.top の本番構成（2026-12-21）

公式ノード（`168.138.222.165`、Ubuntu 20.04 arm64 / Oracle Cloud）で実際に稼働している構成です。
クラウドのセキュリティリストで受信できる TCP ポートが **22 / 80 / 443 / 9393** に限られ、UDP の追加受信は
できないため、次のように標準ポートを組み合わせています。

- **LiveKit 1.9.9 (linux arm64)**
  - `/usr/local/bin/livekit-server`（GitHub 公式 `checksums.txt` の SHA-256 を検証して配置）
  - `/etc/livekit/livekit.yaml`（`0640 root:livekit`）
    - `port: 7880`（HTTP/シグナリング。ループバック専用ではなく、外部からは iptables で遮断）
    - `rtc.tcp_port: 80`（ICE/TCP。TCP 80 は公開済みなのでそのまま到達可能）
    - `rtc.udp_port: 7882`（ICE/UDP 多重化。E2E で UDP 接続を確認済み）
    - `rtc.node_ip: 168.138.222.165`、`use_external_ip: false`
    - `room.max_participants: 35`、`auto_create: true`、`empty_timeout: 300`、録音・egress なし
  - systemd: `/etc/systemd/system/livekit.service`（専用ユーザー `livekit`、`CAP_NET_BIND_SERVICE` のみ付与、
    `RestrictAddressFamilies` に `AF_NETLINK` を含める。無いとルート探索に失敗して起動直後に終了する）
- **シグナリング（WSS）**: `wss://kamelio.top/lk`
  - `/etc/caddy/Caddyfile` に `handle_path /lk/* { reverse_proxy 127.0.0.1:7880 }` を追加。
    クライアントは `wsUrl` に `/lk` を付けて `/lk/rtc/v1` へ接続し、Caddy が `/lk` を外して LiveKit に渡す。
  - Cloudflare 経由の HTTPS/WSS はそのまま 443 → Caddy。
- **HTTP→HTTPS リダイレクトと公開 80/tcp の共有**
  - 公開 80/tcp は LiveKit の ICE/TCP が使用するため、Caddy の HTTP リダイレクトは 8080 で待ち受ける。
  - Cloudflare の IPv4 送信元レンジ（`https://www.cloudflare.com/ips-v4` の 15 範囲）からの TCP 80 だけを
    `iptables -t nat -A PREROUTING -s <CIDR> -p tcp --dport 80 -j REDIRECT --to-ports 8080` で Caddy に回し、
    `INPUT` で同じ送信元レンジからの TCP 8080 を許可する。ルールは `netfilter-persistent save` で永続化。
  - `http://kamelio.top` は 301 で `https://kamelio.top` にリダイレクトされる。
  - Cloudflare 側で「Always Use HTTPS」を有効にすれば、この 8080 回避策は不要になる（有効化後も 301 は維持される）。
  - バックアップ: `/etc/caddy/Caddyfile.bak-20261221`, `/etc/caddy/Caddyfile.bak-20261221-2`
- **ノードの資格情報**
  - `/etc/kamelio/space.env`（`0600 root:root`）に `KAMELIO_SPACE_WS_URL=wss://kamelio.top/lk` と
    API キー/シークレットを保存。`kamelio-node.service` に `EnvironmentFile=/etc/kamelio/space.env` を追加し、
    `ExecStart` で `$KAMELIO_SPACE_WS_URL` / `$KAMELIO_SPACE_API_KEY` / `$KAMELIO_SPACE_API_SECRET` を展開する。
    systemd の展開によりプロセス起動引数には値が渡るため、サーバーへのログイン権限は管理者だけに保つこと。
  - バックアップ: `/etc/systemd/system/kamelio-node.service.bak-20261221`
- **本番確認**
  - `https://kamelio.top/space/config` が `enabled: true` と `wsUrl: wss://kamelio.top/lk` を返す
  - 本番 LiveKit に対してブラウザ E2E 成功（ホスト退出→再入室、招待→参加、マイク publish、
    公開トラックが `encryption: GCM`、キック→鍵更新、旧招待リンク拒否）
  - 本番 API でルーム作成→ホスト参加トークン取得→終了を確認

## クライアントの画面と操作

- サイドバー / モバイルナビの「スペース」→ `/spaces`（ロビー）
  - タイトルを入れて「スペースを開始」→ そのままルームへ入室（ホスト）
  - このタブでホスト中のスペース一覧から再入室（sessionStorage の記録が残っている間）
- `/spaces/:id?invite=...`（参加）
  - 招待されたアカウントでログイン中に開くと自動で参加
  - 招待なし・未招待アカウントでは案内画面のみ（参加不可）
- ルーム画面
  - スピーカー一覧（発言中の緑枠、マイク状態、役割）とリスナー一覧
  - スピーカー/ホスト: 「ミュート解除して発言」でマイクを取得・publish（開始時はミュート）
  - 自動再生制限で音声が止まった場合の「音声を有効にする」ボタン
  - ホスト: 招待フォーム（連絡先から選択 or アカウント ID 手入力、役割、表示名）、
    発行済み招待の再コピー・取消、参加者の退出、スペース終了
  - 状態: E2EE 有効、再接続中、終了、キック、鍵更新待ち
- ロック・アカウント切り替え・タブ終了でルーム画面がアンマウントされると `room.dispose()` と
  Worker 終了、鍵の破棄が走ります。

## セキュリティ上の前提と限界

- **守れるもの**: SFU とノードは音声内容(平文)を復号できない。招待されたアカウント宛ての招待と
  端末鍵でラップされたルーム鍵が無ければ音声を復号できない。退出させた相手は新世代の音声を復号できない。
  ラップ文のすり替え・別ルーム/世代/端末への付け替えは署名検証・文脈束縛で失敗する。
  SFU は P2P 候補を経由せず常に中継のみ（接続先は LiveKit の SFU）。
- **見えるもの**: LiveKit とノードは参加者の IP アドレス、接続時刻、参加/退出、表示名、アカウント ID、
  発行した招待のメタデータ、音声フレームの長さ・間隔・ビットレートを見られる（E2EE でもメタデータは隠れない）。
- **招待トークン**: リンクはアカウント ID に紐づくが、そのアカウントの秘密鍵による所有証明は行わない。
  正規の端末はルーム鍵を復号できるが、リンクとアカウント ID を知る第三者は「同じアカウント」として
  参加 API を叩き、そのアカウントの LiveKit 参加枠と identity を使える（音声は復号できない。
  ただし正規端末と同じ identity で接続すると LiveKit の重複 identity で正規接続を切断させる嫌がらせは可能）。
  リンクの共有範囲は利用者の責任で、ノードのメモリやブラウザ履歴に残りうる。所有証明は今後の課題。
- **ルーム作成 API の無認証**: `POST /space/rooms` は誰でも呼べる。ルーム上限は 64 件・TTL 12 時間なので、
  第三者がありったけのルームを作成して新規作成を妨げる可用性攻撃は成立する（ノード再起動で解消）。
  既存のメールボックス登録のような PoW や認証は未導入。
- **端末の侵害・録音**: 参加者端末での録音や画面録画は防げない。改造クライアントは E2EE を無効にできる
  （その場合でも SFU は平文を扱わないが、他の参加者に自分の音声がそのまま届く）。録音機能はアプリに無い。
- **ホスト権限**: `hostKey` を持つ者は誰でも招待・終了・ローテーションできる。タブを閉じると失う。
- **LiveKit サーバー API 未使用**: キックは「参加権限の失効 + 鍵更新 + クライアントの自己切断」で実現する。
  改造クライアントは LiveKit への接続自体は残せるが、新世代の音声は復号できない。SFU 側で即時切断したい場合は
  RoomService（`RemoveParticipant` / `DeleteRoom`）の追加を将来行う。
- **状態の揮発**: ノード再起動でルームは消える（クライアントは `room_not_found` で退出）。
  LiveKit の空ルームは `empty_timeout` で消える。
- **ルーム終了後の旧トークン**: 終了時にクライアントは切断し、状態ポーリングで終了を検知する。
  ルームの最大寿命(12 時間)に合わせて JWT の有効期間も 12 時間。終了直後に改造クライアントが
  接続を維持することは理論上可能だが、
  他クライアントはポーリングで終了を検知して退出し、SFU のルームも空になれば消える。
  RoomService の `DeleteRoom` を追加すれば即時削除できる。
- **ブラウザ対応**: 検証は Chrome 系（`RTCRtpScriptTransform` と `createEncodedStreams` の両方をサポート）のみ。
  Safari / Firefox は E2EE 対応差があるため対象外。Android Chrome も同じ API を持つが未検証。
- **iOS の制約**: 画面ロック・バックグラウンドで音声が止まる場合がある（バックグラウンド再生は MVP 外）。
- **フォロー限定**: 現在は「アカウント指定の招待制」のみ実装。フォロワー全員への一括配布や
  フォロー関係のサーバー検証はまだ無い（アカウント ID を知っていれば招待できる）。
- **鍵ラップのアルゴリズム差**: 鍵ラップは kamelio の X25519 + ML-KEM-1024 + Camellia-256/GCM。
  メディアフレームの E2EE は LiveKit の Insertable Streams 実装（WebCrypto AES-GCM / SFrame）であり、
  カーネル(管理)鍵はハイブリッド KEM で配っているが、フレーム暗号自体は LiveKit の方式に従う。
- **多端末**: ホスト・参加者とも、招待時点の検証済み端末リストに載っている各端末へラップする。
  招待後に追加された端末はそのラップ文では開けないため、再招待（またはローテーションで再配布）が必要。
  また 1 つの招待（1 アカウント）につき LiveKit の参加 identity は 1 つなので、**同じアカウントの
  複数端末で同時に同じスペースへ入室すると、後から入った接続が優先されて先の接続は切断される**。
- **Verification**: LiveKit の E2EE はキー配布者の真正性をクライアントの署名検証で担保している。
  参加者同士の表示名は LiveKit メタデータ由来で、ホスト端末署名の招待で指定された名前を使う。

## 残課題（次のスライス）

1. **フォロー限定スペース**: フォロワー一覧の検証と、オンラインでないフォロワー端末への鍵配布設計
2. **話者昇格・降格 / 遠隔ミュート**: LiveKit RoomService API または許可されたデータメッセージ
3. **LiveKit RoomService 連携**: 終了・キック時の `RemoveParticipant` / `DeleteRoom`、サーバー側の同時接続数監視
4. **ルームの永続化**: ノード再起動をまたぐルーム・招待の復元（現在はメモリのみ）
5. **ホスト権限の安全な保存**: パスキーや Vault 内の暗号化保存、複数端末からの管理
6. **TURN/TLS の本番設定と負荷試験**: 5 話者 × 30 リスナーの長時間・劣化回線・再接続
7. **UI**: モバイルでの実機確認、招待履歴、通知連携、スペース告知投稿
8. **E2EE 詳細ログの抑制**: LiveKit のログレベル・メタデータ最小化
9. **キーラチェットの世代管理**: 現在は LiveKit 標準のラチェット + ルーム鍵差し替え。鍵更新中の
   フレーム欠落時間をさらに縮めるには、次世代鍵を事前配布して切り替えタイミングを同期する方式を検討

## 実装ファイル一覧

| ファイル | 役割 |
|---|---|
| [crates/kamelio-core/src/space.rs](../crates/kamelio-core/src/space.rs) | ルーム鍵ラップ（X25519+ML-KEM-1024 / HKDF / Camellia-256-GCM）と base64url |
| [crates/kamelio-net/src/space.rs](../crates/kamelio-net/src/space.rs) | `/space/*` API、席管理、LiveKit JWT 発行、ラップ文の検証・保管 |
| [ui/src-tauri/src/engine/spaces.rs](../ui/src-tauri/src/engine/spaces.rs) | `space_seal_room_key` / `space_open_room_key`（端末リスト取得、署名、暗号化/復号） |
| [ui/src-tauri/src/lib.rs](../ui/src-tauri/src/lib.rs) / [ui/src-web/src/lib.rs](../ui/src-web/src/lib.rs) | エンジンコマンド登録（デスクトップ・WASM 共通） |
| [ui/src/spaces.ts](../ui/src/spaces.ts) | Space API クライアント、ルーム鍵ユーティリティ、ホスト記録 |
| [ui/src/spaceAudio.ts](../ui/src/spaceAudio.ts) | LiveKit E2EE 音声セッション（ExternalE2EEKeyProvider + Worker） |
| [ui/src/screens/Spaces.tsx](../ui/src/screens/Spaces.tsx) | スペースロビー |
| [ui/src/screens/SpaceRoom.tsx](../ui/src/screens/SpaceRoom.tsx) | ルーム画面（参加・ホスト操作・状態ポーリング） |
| [ui/src/components/Icon.tsx](../ui/src/components/Icon.tsx) / [Sidebar.tsx](../ui/src/components/Sidebar.tsx) / [AppLayout.tsx](../ui/src/components/AppLayout.tsx) | スペースアイコンと Web 限定ナビ |
| [ui/src/App.tsx](../ui/src/App.tsx) | `/spaces`, `/spaces/:id` の遅延ロードルート |
| [deploy/livekit.yaml.example](../deploy/livekit.yaml.example) | LiveKit SFU 設定例 |
| [crates/kamelio-node/src/main.rs](../crates/kamelio-node/src/main.rs) | `--space-ws-url` / `--space-api-key` / `--space-api-secret` |
