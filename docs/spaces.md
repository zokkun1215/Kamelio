# 音声スペース（Web 版限定・URL参加・E2EE）

X Spaces のような音声ルームを、**Web 版だけで**提供する MVP の設計と運用手順です。
話者はホストを含め最大 5 人、リスナーは最大 30 人。ホストが発行する**参加 URL を知っている人**は
サインイン後にリスナーとして参加でき、話者になるには**アカウント指定の招待リンク**か、
**挙手してホストの承認**が必要です。
音声とスペース内チャット・リアクションは WebRTC の Insertable Streams E2EE
（`RTCRtpScriptTransform` + WebCrypto、LiveKit の E2EE 実装）で暗号化し、
SFU（LiveKit）は暗号化フレームを中継するだけで復号・ミックス・録音をしません。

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
- **URL 参加（共有リンク）**: ホストは入室後に参加 URL を発行します。URL のフラグメントに
  リンク参加トークンとリンク鍵が入り、URL を知っている人はリスナーとして参加できます（後述）。
- **X Spaces に寄せた操作**: 共有 URL、挙手→ホスト承認でスピーカー昇格、スピーカーの降格・
  リスナーへの降格、ホストによるミュート指示、スペース内チャット、リアクション、共同ホスト、
  バックグラウンド再生。
- **録音・文字起こし・Safari/Firefox 対応・フォロー限定の自動判定・
  スケジュール/リマインダー**はこのスライスには含めていません（後述の残課題）。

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

### 1.5 共有 URL（リンク参加）の鍵配布

X Spaces の共有リンクのように、URL を知っていればリスナーとして参加できる経路です。

1. ホスト端末は共有 URL 用に 32 バイトの**リンク鍵**を生成し、URL のフラグメントへ
   `#/spaces/<roomId>?link=<linkToken>&k=<linkSecretHex>` の形で入れます。
   `#` 以降は HTTP リクエスト・Referer・ノードのログには送られません。
2. ホスト端末は現在世代のルーム鍵をリンク鍵で包み（HKDF-SHA-256 + Camellia-256/GCM、
   文脈はルーム ID・世代・ホストアカウントを束縛）、`POST /space/rooms/:id/share-link` で
   ノードへ預けます。ノードが受け取るのは `linkToken` と暗号文だけで、**リンク鍵は受け取りません**。
   ラップ文の識別子は `pwhkdf-sha256-camellia256gcm-v1`（導入時の歴史的な名前で、実際は
   高エントロピー乱数に対する HKDF-SHA256。既存クライアント/ノードとの互換のため変更しません）。
3. 参加者は URL の `linkToken` で `POST /space/rooms/:id/join-link` を呼び、リスナー用 JWT・
   メンバートークン・現在世代のリンク用ラップ文を受け取ります。リンク鍵はブラウザ内だけで使い、
   ラップ文を開いてルーム鍵を得ます。ノードは暗号文を復号できません。
4. 共有 URL からの参加者は既定で**リスナー**です。同じアカウントで開き直すと同じ memberId/identity を
   再利用しますが、メンバートークンは再入室ごとにローテーションします(旧タブの退出後片付けが
   新しい接続の席を消さないため。旧タブは `member_invalid` で切断されます)。
5. 世代更新（退出させる・招待取消など）では、ホストが残るリンク鍵を同じまま新しいルーム鍵を
   包み直し、`/rotate` に `linkEnvelope` を載せます。接続中のリンク参加者は状態ポーリングで
   新しい `linkEnvelope` を受けて鍵を切り替えます。共有 URL 自体は変わりません。
6. ホストが「作り直す」を選ぶと新しいリンクトークンを発行し、古い URL は無効になります。
   **リンク鍵は維持する**ため、すでに接続中のリンク参加者はそのまま継続でき、状態ポーリングで
   新しい `linkToken` を受け取って表示中の共有 URL も更新されます（新しい参加者には新しい URL が必要）。
   退出させられたアカウントはノードの拒否リストに入り、同じ共有 URL から再参加できません。
7. 共有 URL から参加したメンバーは「退出」するとノードのメンバー登録が削除され、リスナー/話者の席が空きます。
   同じアカウントが再度 URL を開けば新しいメンバーとして参加できます（退出させられた場合は拒否）。
   アカウント指定の招待で参加したメンバーは、再入室できるよう退出後も登録を残します。
   タブを閉じる・クラッシュなど退出 API を送れない場合は席が残るため、ホストが roster から退出させてください。

共有 URL は**リンクを知る人が参加・復号できる capability**です（X Spaces の共有リンクと同じ前提）。
URL を転送された第三者もリスナーとして参加できます。リンク鍵は平文のルーム鍵ではないものの、
リンク用ラップ文を開けるため、URL の共有範囲は利用者の責任になります。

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
2. 新しいルーム鍵を生成し、残る全アカウントの端末へラップ（全員ぶん揃わなければローテーションを中止）。
   端末宛てラップの対象は「残る招待」と「ホスト以外の共有 URL 経由でない参加者」で、共有 URL 参加者には
   端末宛てを送らない（リンク用ラップだけで受け取る。クライアントは roster の `viaLink` を除外し、
   余分な端末宛てラップを送るとサーバーが `unexpected_envelope` で拒否する）
3. `POST /space/rooms/:id/rotate` に `epoch = 現在 + 1`、キック対象、ラップ文、
   共有 URL があれば `linkEnvelope` を送る（ノードは 1 回のロック内でキック・招待削除・
   世代更新・ラップ文の差し替えを確定。退出させたアカウントは共有 URL からの再参加も拒否）
4. 成功したらホストも `keyProvider.setKey(newKey)` へ切り替える

応答だけ失われた場合の回復: ホストは新しい自分用ラップとランダムな要求 ID を送信前にタブの保存領域へ
書いておき、ローテーション応答が届かなくても、状態ポーリングでサーバーの世代と要求 ID が一致すると
確認できたらその鍵で自動的に切り替える（別のローテーションが確定していれば自分の鍵は採用しない）。
共有 URL の発行・作り直しもリンク秘密とその SHA-256 コミットメントを要求前に保存して直列化し、
再試行や同時実行で別の秘密の URL が混ざらないようにする。ホスト端末間でコミットメントが食い違う
場合は手元の秘密で共有 URL を作り直す。

退出させられた側は次の状態ポーリングで `member_invalid` を受け取り、LiveKit から切断して画面を終了します。
仮に改造クライアントが切断を無視して LiveKit に残っても、**新しい世代の鍵は届かず、新しい音声は復号できません**。
旧世代のフレームは残る参加者の鍵では復号できません。

残る参加者は、状態ポーリング（通常 1.5 秒間隔）で `epoch` の変化と新しいラップ文（リンク参加者は
`linkEnvelope`）を受け取り、署名検証またはリンク鍵での復号 → `keyProvider.setKey(newKey)` を行います。
切り替え中に旧鍵のフレームで起きる復号失敗は
正常な過渡状態として扱い、生の英語エラーを表示せず、状態確認を即時実行します（短い猶予時間つき）。
同じ世代のラップ文は再送しないため、定常ポーリングの応答は小さく保たれます。
なお鍵更新の瞬間、残る参加者の音声は切り替え完了まで一時的に途切れます（通常は 1 秒前後）。
バックグラウンドのタブではブラウザのタイマー間引きにより切り替えが遅れることがあります。

### 4. ホスト権限

ルーム作成時に一度だけ 32 バイトの `hostKey` を返します。ノードは SHA-256 ハッシュだけを保存し、
招待発行・ローテーション・終了・ホスト入室は `hostKey` が必要です。

- ブラウザは `hostKey` と共有 URL 用の `linkSecret` を **sessionStorage** にだけ保存します
  （タブを閉じると消える。平文のルーム鍵は保存しない）。
- ホストのルーム鍵は、自分の端末宛てにもラップした暗号文（`selfEnvelopes`）として保存し、
  再読み込み時はそれを開いて復元します。開けないほど世代が進んでいる場合は、ホスト権限で
  残る全員へ新しい鍵を配り直して復帰します。
- `hostKey` を失うと管理操作はできなくなりますが、参加者の音声・チャットは継続し、ルームは最大 12 時間で消えます。

### 4.5 共同ホスト

ホストは元の `hostKey` を使って、ホスト以外の参加者へ共同ホスト権限を付与・取り消しできます
（`POST /space/rooms/:id/cohost`、`{hostKey, memberId, enabled}`）。

- 状態は `Member.cohost` に持ち、`/state`・`/token`・参加応答・roster のメンバーに `cohost` が入ります。
  付与・取消はサーバー側で即時有効です（取り消された共同ホストの `memberToken` は以後の管理 API で拒否されます）。
- 共同ホストは自分の `memberToken` を管理 API の `hostKey` フィールドに渡して、
  `roster`・`role`・`decline-speak` を使えます。`roster` の応答では招待トークン(`invites`)と
  共有 URL のトークン(`link`)は返しません。LiveKit の参加者 metadata に `cohost:true` が入り、
  E2EE 制御メッセージによるミュート指示を送れます。
- 招待発行・共有 URL の発行/作り直し・鍵ローテーション（退出させる）・終了・共同ホストの付与/取消は
  元のホストの `hostKey` が必要です。共同ホストに LiveKit の `roomAdmin` は与えません。
- クライアントは `/state` の `role` / `cohost` の変化を検知すると `/token` を取り直して同じルーム鍵で
  再接続します（スピーカー中は再接続時に音声・映像が一時的に切れます）。権限取消後も古い LiveKit トークンの
  metadata は `cohost:true` のままですが、管理 API は即座に拒否され、状態ポーリングで再接続して解消します。

### 5. 席数と権限

- 話者枠は**ホストを含めて最大 5**。招待時に枠を予約し、挙手からの昇格も同じ上限を検査します。
  6 人目の話者招待・昇格は `speaker_full` で拒否。
- リスナーは最大 30 人（招待と共有 URL からの参加をアカウント単位で数える）。
  同様に上限超過は `listener_full` で拒否。
- LiveKit の参加トークン（HS256 JWT）の grant で `canPublish` を話者・ホストだけに与えます。
  リスナーは `canPublish: false` / **`canPublishData: true`** で、音声は publish できませんが、
  E2EE のデータストリームでスペース内チャット・リアクションを送れます。
- 挙手は `POST /space/rooms/:id/speak-request` でノードに記録し、ホストの roster に `speakRequests` として出ます。
  挙手済みのリスナーをホストが `role` で speaker に承認すると、対象のクライアントは状態ポーリングで
  役割変化を検知し、`/token` で新しい JWT を取得して同じ identity のまま接続し直します
  （LiveKit の `canPublish` は JWT に固定されるため）。スピーカー自身の `step-down` と
  ホストによるリスナー降格も同じ経路です。
- **挙手していないリスナーへのホスト昇格は本人の同意待ち**: `/role` で `role:"speaker"` を指定しても、
  対象が `speakRequests` にいなければ即座にスピーカーにせず、ノードの `promote_requests` に参加者 ID を
  記録して `role:"listener", promotionRequested:true` を返す。対象の `/state`・`/token` 応答には
  `promoteRequested:true` が入り、クライアントは「スピーカーへの昇格リクエスト」と
  「同意してスピーカーになる」「断る(リスナーのまま)」ボタンを表示する。
  - 同意: `POST /space/rooms/:id/promote-accept`（`memberToken`）。依頼が無ければ
    `promotion_not_requested`(409)。席上限を再検査し、満杯なら依頼を消して `speaker_full`(409)。
    成功時はメンバー（と対応する招待）の役割を speaker にし、`speakRequests`/`promote_requests` を
    消して `{role:"speaker", promotionRequested:false}` を返す。クライアントは応答後に状態確認を
    即時化してロール変化を検知し、`/token` で話者用 JWT を取得して再接続する。
  - 断る: `POST /space/rooms/:id/promote-decline`（`memberToken`）。依頼を消してリスナーのまま
    `{role:"listener", promotionRequested:false}` を返す。
  - ホストの取り消し: リスナーへ `role:"listener"` を指定すると同意待ちを解除して
    挙手も取り除く。対象が退出（`/leave`）・キック（`/rotate`）されたときは
    `promote_requests` も掃除する。ホストの roster の各メンバーには `promoteRequested` が入り、
    同意待ちの間は「昇格の同意待ち」と「昇格依頼を取り消す」ボタンを出す。
  - 挙手済みのリスナーは本人が発言を希望しているため、従来どおりホストの承認で即座に昇格する。
- 共有 URL のメンバーは 1 アカウントにつき 1 メンバーだけ。アカウント指定の招待が既にある相手は
  共有 URL から二重参加できず、共有 URL から参加済みの相手へアカウント招待も発行できない
  (`invite_exists` / `member_link_exists`)。役割変更はホストの昇格・降格で行います。
- 招待は 1 アカウント 1 件。同じアカウントへの再招待は既存の招待を更新します。参加済みの役割は
  ホストの昇格・降格（または退出させて再招待）で変わります。招待の役割とメンバーの役割は同期されます。

### 6. スペース内チャット・リアクション・ホスト制御

- **チャット**: テキストストリーム topic `kamelio.space.chat.v1`。全ロール（リスナー含む）が送信可能。
  1 メッセージ最大 1000 書記素かつ 8192 バイト。接続中の参加者だけに届き、**サーバーには履歴を保存しません**
  （後から参加した人には過去のチャットは見えません。X Spaces のライブチャットに近い揮発性）。
  フロントは最大 200 件を保持する。同じタブで退出・再入室したときは、ルームがまだ開いていれば
  自分が見ていた履歴を表示するため、アカウント+ルーム単位のスナップショットを `sessionStorage` に
  最大 8 ルーム・1 ルーム 200 件/128KiB・13 時間で保持する（平文・タブを閉じると消える。
  ルーム終了・退出させられたときは削除）。サーバーや他の参加者へ送ることはない。
- **リアクション**: topic `kamelio.space.reaction.v1`、許可した絵文字だけ（`❤️ 👏 😂 🎉 🔥`）。
  受信側で数秒浮かせて消します。
- **E2EE の強制**: 送信は `room.isE2EEEnabled` を確認し、送信結果の `encryptionType === GCM` を
  確認します(外側は LiveKit のデータチャネル E2EE)。ただし livekit-client 2.26.3 は送信側
  `EncryptedPacket.encryptionType` を設定せず、受信した `reader.info.encryptionType` だけでは
  暗号化判定が不確実です。そこでチャット・リアクション・制御メッセージは、
  現在世代のルーム鍵から HKDF-SHA-256 で用途別サブ鍵(chat / reaction / control)を導出し、
  AES-256-GCM(ルーム ID・用途を AAD に束縛)でアプリ層にも包みます。受信側は認証・復号に
  成功したペイロードだけを受け付け、平文や別ルーム・別世代・別用途の注入は無視します。
  データストリームの受信上限は 16 KiB、同時オープン数は 1 参加者 16 本に制限します。
  SDK の `readAll()` は無圧縮ストリームを無制限に連結するため使わず、ASCII の封筒だけを
  16 KiB まで自前で読み、超過・非 ASCII は中身を捨てて最後まで読み切ります
  （未消費のまま放置して SDK 側のキューに溜まるのも防ぐ）。
- **ホストのミュート指示**: topic `kamelio.space.control.v1` の `{v:1,t:"mute"}` を対象 identity へ送ります。
  受信側は送信者がホスト（LiveKit トークン由来の metadata role）であることを確かめてからマイクを切ります。
  これは正直なクライアント向けの協調制御で、サーバー側で強制するものではありません（後述の限界）。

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
| `POST /space/rooms/:id/share-link` | `hostKey` | 共有 URL 用の `linkEnvelope` を預かり `linkToken` を発行（`newToken:true` で再発行） |
| `POST /space/rooms/:id/join-link` | 共有 URL の `linkToken` + アカウント | リスナーとして参加。JWT、リンク用ラップ文を取得（退出済みアカウントは拒否） |
| `POST /space/rooms/:id/state` | `memberToken` | 終了・キック・世代更新・役割/挙手/共同ホスト状態・自分宛てラップ文・リンク参加者向け `linkToken` の確認 |
| `POST /space/rooms/:id/token` | `memberToken` | 現在の役割・共同ホスト状態に応じた LiveKit JWT を再取得（昇格・降格・共同ホスト変更後の再接続用） |
| `POST /space/rooms/:id/speak-request` | `memberToken` | リスナーの挙手・取り下げ |
| `POST /space/rooms/:id/decline-speak` | `hostKey` または共同ホストの `memberToken` | 挙手の却下 |
| `POST /space/rooms/:id/role` | `hostKey` または共同ホストの `memberToken` | 参加者をスピーカーへ承認・リスナーへ降格（席数上限を検査。挙手していないリスナーへの speaker 指定は同意待ちを作る） |
| `POST /space/rooms/:id/cohost` | `hostKey` | ホスト以外のメンバーへ共同ホスト権限を付与・取り消し |
| `POST /space/rooms/:id/promote-accept` | `memberToken` | ホストからのスピーカー昇格依頼に同意（席数を再検査して speaker へ変更） |
| `POST /space/rooms/:id/promote-decline` | `memberToken` | ホストからのスピーカー昇格依頼を断る（リスナーのまま） |
| `POST /space/rooms/:id/step-down` | `memberToken` | スピーカー自身がリスナーへ戻る |
| `POST /space/rooms/:id/leave` | `memberToken` | 共有 URL から参加したメンバーが退出して席を空ける（冪等、アカウント招待は登録を残す） |
| `POST /space/rooms/:id/roster` | `hostKey` または共同ホストの `memberToken` | 参加者・招待・挙手一覧・共有リンク情報・席使用状況の一覧（共同ホストには招待・共有リンク情報を返さない） |
| `POST /space/rooms/:id/rotate` | `hostKey` | 世代 +1、キック/招待取消、新世代ラップ文と `linkEnvelope` の一括確定 |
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

2026-12-21 に追加した共有 URL・挙手・チャット・リアクションも同じ構成で確認済みです:
- ホスト入室後に参加 URL が自動発行され、リンク鍵が URL フラグメントにだけ入ること
- 別アカウントが参加 URL を開くとリスナーとして入室し、E2EE 有効で接続すること
- リスナー→ホスト、ホスト→リスナーのチャットが双方向に届き、リアクションがホストに表示されること
- リスナーが挙手 → ホストが承認 → 対象が新しい JWT で再接続してスピーカーになり、
  マイクを publish でき、昇格後もチャットが届くこと
- ホストのミュート指示で対象のマイクが止まり、スピーカーが自主降格（リスナーに戻る）して
  再接続した後もチャットを送れること
- 上記の既存招待リンク（スピーカー）→ 退出 → 鍵ローテーション → 旧招待拒否も回帰確認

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
  - 2026-12-21 追加反映（`d7b5bbc`）: ノードを再ビルド・再起動し、Web 版（`/opt/kamelio/web`）も配置。
    本番 API で `share-link` → `join-link`（`role: listener`, `viaLink: true`, `linkEnvelope` あり,
    JWT の `canPublish: false` / `canPublishData: true`）→ `leave` → `end` を確認。
    配信中の Web アセット（最新 `SpaceRoom` チャンク）が HTTP 200 で取得できることも確認。

## クライアントの画面と操作

- サイドバー / モバイルナビの「スペース」→ `/spaces`（ロビー）
  - タイトルを入れて「スペースを開始」→ そのままルームへ入室（ホスト）
  - このタブでホスト中のスペース一覧から再入室（sessionStorage の記録が残っている間）
- `/spaces/:id?invite=...`（アカウント指定の招待）
  - 招待されたアカウントでログイン中に開くと自動で参加（スピーカーまたはリスナー）
- `/spaces/:id?link=...&k=...`（共有 URL）
  - URL を知っていてサインイン中のアカウントならリスナーとして自動参加（同じアカウントは同じメンバーを再利用）
  - URL の `k` はノードへ送らないリンク鍵。リンクが無効・不完全ならエラー画面
  - 参加済みのリスナーはロビーや招待なしの `/spaces/:id` からは入れない（共有 URL または招待リンクが必要）
  - kamelio 内(同一オリジンの Web 版)の投稿・DM・グループチャットに貼られた参加 URL / 招待 URL を
    クリックしたときは外部サイト警告や新しいタブを経由せず、アプリ内で `/spaces/:id` へ遷移して
    そのまま参加する(`external-link.tsx` → `spaceLink.ts`。同一 origin の `/spaces/<id>` だけを対象にし、
    引き継ぐクエリは `invite` / `link` / `k` のみ)。他のオリジンや他の kamelio ルートは従来どおり
    外部リンク警告を出す
- ルーム画面
  - スピーカー一覧（発言中の緑枠、マイク状態、役割）とリスナー一覧（挙手中は青枠）
  - スピーカー/ホスト: 「ミュート解除して発言」でマイクを取得・publish（開始時はミュート）。
    スピーカーは「リスナーに戻る」で自主降格
  - リスナー: 「挙手して話す」→ ホストの「話者に承認」でスピーカーへ昇格（`/token` 再取得→再接続）。
    「挙手を取り下げる」、ホストは「却下」。ホストが挙手していないリスナーを「話者に昇格」した場合は
    即座に昇格させず、リスナー画面に「スピーカーへの昇格リクエスト」カードと
    「同意してスピーカーになる」「断る(リスナーのまま)」ボタンを表示し、同意後にスピーカーへ切り替える。
    同意待ちの間はリスナーの挙手ボタンを隠し、ホスト側の参加者一覧には「昇格の同意待ち」と
    「昇格依頼を取り消す」ボタンを表示する。
  - 自動再生制限で音声が止まった場合の「音声を有効にする」ボタン
  - バックグラウンド再生: スペース参加中は、別タブ・別アプリへ切り替えても受信音声を再生し続ける。
    音声は通常の `<audio>` 要素で再生するため、デスクトップブラウザの非表示タブと Android Chrome の
    バックグラウンド再生で動く（iOS Safari は E2EE 非対応のため対象外。Android は端末・OS による差がある）。
    Media Session API で OS のメディア通知・ロック画面にスペース名・ホスト名・ロゴと再生/一時停止を表示し、
    一時停止は接続・マイクを維持したままローカル出力だけを止める（アプリ内にも「音声を再開」バナーを表示）。
    画面復帰時は自動再生状態と音声要素を確かめ直して再生を再開する。スペース参加中は自動ロックを抑止し、
    退出後に自動ロックの計時をやり直す（Settings の自動ロック説明にも明記）。
  - 参加 URL カード: ホストは入室後に自動発行、コピー・作り直し（リンク鍵は維持し、接続中のリンク参加者も
    状態ポーリングで新しい URL に追従）。共有 URL からの参加者もコピー可
  - スペース内チャット: 全ロール送信可、1000 書記素/8192 バイト、最大 200 件を表示。
    Enter で送信、Shift+Enter 改行、残り文字数・オーバー表示、送信エラー表示。
    同じタブで退出・再入室し、ルームがまだ開いていれば、そのタブで前に見ていた履歴を復元する
    (アカウント+ルームで分離、平文、タブを閉じる・ルーム終了・退出させられたときに消える)
  - カメラ(話者・ホストのみ): マイク操作横の「カメラをオン」を押すと確認ダイアログ
    (「カメラの映像は、接続中のスペース参加者に共有されます」)を挟み、確認後だけカメラ映像を E2EE のまま
    LiveKit へ publish してスピーカー一覧のカードに表示する(カメラ OFF 時はアバター)。
    キャプチャは 640×360・15fps、VP8 単一レイヤー・最大 300kbps・simulcast なしに制限する。
    既定はオフ。リスナーは publish 不可(トークンの `canPublish: false`。昇格後に可能)。
    ルーム切断・役割変更時はカメラトラックを停止する。E2EE の Insertable Streams で映像も
    暗号化されるが、SFU には映像の解像度・フレームサイズ等のメタデータは見える。
  - ノイズキャンセル(話者・ホストのマイク操作横): 「標準 / 強め / オフ」を端末ローカルに保存。
    標準はブラウザの `noiseSuppression`(+エコーキャンセル・自動ゲイン)、強めはブラウザの
    ノイズ抑制(対応ブラウザでは `voiceIsolation`)に加えて AudioWorklet でハイパス(約100Hz)・
    緩いローパス(約9kHz)・環境音を学習するヒステリシス付きゲート(無音時約-20dB、発話時素通し)を
    端末内で適用。オフはノイズ抑制なし(エコーキャンセル・自動ゲインは有効のまま)。処理は
    E2EE 暗号化の前に端末で行い、SFU・ノードには処理前後の差分は見えない。AudioWorklet が
    使えない・失敗した場合は標準の抑制にフォールバックする。設定を変えると公開中のマイクは
    新しい設定で作り直される(ミュート中なら次回マイクオン時から反映)。
  - リアクション: `❤️ 👏 😂 🎉 🔥` を E2EE データストリームで送り、右下に短く浮かせて表示
  - ホスト: 招待フォーム（連絡先から選択 or アカウント ID 手入力、役割、表示名）、
    発行済み招待の再コピー・取消、挙手の承認/却下、スピーカーのミュート指示・リスナー降格、
    参加者の話者昇格・退出、共同ホスト権限の付与/取消、全員ミュート、スペース終了。退出・招待取消のあとは
    共有 URL の作り直しを確認する（拒否はアカウント単位で、別アカウントの URL 再参加を防ぐため）
  - 共同ホスト: ヘッダーとバッジに「共同ホスト」を表示し、「共同ホスト操作」カードで参加者一覧・
    挙手の承認/却下・スピーカーのミュート指示・話者昇格（同意待ち）・リスナー降格を行える。
    招待・共有 URL の再発行・スペース終了・退出させる・共同ホストの付与/取消は表示しない。
  - 状態: E2EE 有効(音声・チャット)、再接続中、役割切り替え中、終了、キック、鍵更新待ち
  - 空室の扱い: ほかの参加者が退出しても、ホスト自身が残っている間は終了しない。
    ホスト以外の接続中参加者がいない状態でホストが退出ボタンを押すと `/end` を呼んでルームを終了・削除する
    (ほかの参加者がいる場合の退出はルームを継続。接続断中は他の参加者の有無を確かめられないため終了しない)。
    接続断中の参加者や LiveKit に接続せずメンバー登録だけ残っている招待は数えない。
  - プロフィールアイコン: 参加者一覧・スピーカーカード・チャットは、LiveKit の participant metadata に載せた
    プロフィールのアバター参照(`km1|image/...`)を表示する。アバター参照は参加時に API へ申告して検証され、
    ルーム内のメンバー/JWT metadata に含まれる(空なら未設定)。古いノードや未設定時は連絡先キャッシュと
    イニシャル表示にフォールバックする。
  - 退出: 共有 URL からの参加者は `/leave` でメンバー登録を削除して席を空ける
    （画面のアンマウント時も best-effort。アカウント招待の参加者は登録を残す）
- ロック・アカウント切り替え・タブ終了でルーム画面がアンマウントされると `room.dispose()` と
  Worker 終了、鍵・リアクション・リンク鍵の破棄、Media Session 表示の消去が走ります。同じタブのチャット履歴
  (`sessionStorage`)は退出・画面移動では残し、タブ終了・ルーム終了・退出させられたときに消えます。

## セキュリティ上の前提と限界

- **守れるもの**: SFU とノードは音声・チャット・リアクションの内容(平文)を復号できない。
  招待されたアカウント宛ての招待、または共有 URL のリンク鍵で包まれたルーム鍵が無ければ
  音声・チャットを復号できない。退出させた相手は新世代の音声・チャットを復号できない。
  ラップ文のすり替え・別ルーム/世代/端末への付け替えは署名検証・文脈束縛で失敗する。
  チャット・リアクション・制御メッセージは E2EE のデータストリームだけを受け付け、平文は拒否する。
  SFU は P2P 候補を経由せず常に中継のみ（接続先は LiveKit の SFU）。
- **見えるもの**: LiveKit とノードは参加者の IP アドレス、接続時刻、参加/退出、表示名、アカウント ID、
  発行した招待・共有リンクのメタデータ、音声フレームの長さ・間隔・ビットレート、
  映像の解像度・フレームサイズ・ビットレート(内容は E2EE で暗号文)、
  チャット/リアクションの送信者・サイズ・時刻（内容は暗号文）を見られる（E2EE でもメタデータは隠れない）。
- **共有 URL の性質**: URL を知る人は誰でもリスナーとして参加・復号できる（bearer capability）。
  `k` は URL フラグメントにあり HTTP リクエストには載らないが、ブラウザ履歴・コピーしたリンク・
  共有先には残る。ホストがリンクを作り直すと古い URL のトークンは無効になり、新しいトークンが
  発行されるが、リンク鍵は維持されるため接続中のリンク参加者は状態ポーリングで新しい URL を受け取り、
  そのまま・以後の世代更新も継続できる。退出させられたアカウントは `banned_accounts` で
  共有 URL からの再参加も拒否する。ただし拒否はアカウント単位なので、URL を知る第三者が別アカウントで
  参加し直せば新しい世代も復号できる。完全に締め出すには共有 URL も作り直す必要があり、ホスト画面では
  退出・招待取消の直後に参加 URL を作り直すか確認する（作り直しはリンク鍵を維持するため、残る参加者は
  そのまま継続し、新しい URL はリンク参加者の画面にも反映される）。
- **招待トークン**: リンクはアカウント ID に紐づくが、そのアカウントの秘密鍵による所有証明は行わない。
  正規の端末はルーム鍵を復号できるが、リンクとアカウント ID を知る第三者は「同じアカウント」として
  参加 API を叩き、そのアカウントの LiveKit 参加枠と identity を使える（音声は復号できない。
  ただし正規端末と同じ identity で接続すると LiveKit の重複 identity で正規接続を切断させる嫌がらせは可能）。
  リンクの共有範囲は利用者の責任で、ノードのメモリやブラウザ履歴に残りうる。所有証明は今後の課題。
- **共有 URL 参加者の本人確認なし**: `join-link` はリンク参加トークンとアカウント ID だけで参加でき、
  そのアカウントの秘密鍵による所有証明は行わない。表示名もクライアントの申告。退出させたアカウントは
  `banned_accounts` で同じ URL からの再参加を拒否するが、別アカウントで開き直すことまでは防げない
  （公開リンクの性質として受容）。
- **ルーム作成 API の無認証**: `POST /space/rooms` は誰でも呼べる。ルーム上限は 64 件・TTL 12 時間なので、
  第三者がありったけのルームを作成して新規作成を妨げる可用性攻撃は成立する（ノード再起動で解消）。
  既存のメールボックス登録のような PoW や認証は未導入。
- **ノードの保管上限**: ルームごとに保管する鍵ラップ文は 256 個、ノード全体で 2048 個まで
  （超過は `envelope_capacity` で拒否）。退出済み（拒否）アカウントは 1 ルーム 256 件まで
  （超過は `ban_capacity` で拒否し、スペースを終了して作り直す）。無認証の招待発行・ローテーションで
  ノードのメモリが増え続けないための上限で、ルームの同時保持数 64 と合わせて有界化している。
- **端末の侵害・録音**: 参加者端末での録音や画面録画は防げない。改造クライアントは E2EE を無効にできる
  （その場合でも SFU は平文を扱わないが、他の参加者に自分の音声がそのまま届く）。録音機能はアプリに無い。
- **ホスト権限**: `hostKey` を持つ者は誰でも招待・終了・ローテーション・共有 URL 再発行・
  共同ホスト付与ができる。タブを閉じると失う。
- **共同ホスト権限**: ホストが付与したメンバーは、`memberToken` を管理 API の認証に使って
  話者管理（roster・role・decline-speak）と E2EE のミュート指示を行える。`memberToken` は
  メンバー本人の参加資格そのものなので、漏えいした場合は失効（退出・再入室・ホストによる取消）まで
  管理操作を許す。共同ホストの取消はサーバー側で即時有効で、LiveKit metadata 上の `cohost` は
  本人の再接続で消える。招待トークン・共有 URL トークンは共同ホストへ返さない。
- **LiveKit サーバー API 未使用**: キックは「参加権限の失効 + 鍵更新 + クライアントの自己切断」で実現する。
  改造クライアントは LiveKit への接続自体は残せるが、新世代の音声・チャットは復号できない。SFU 側で即時切断したい場合は
  RoomService（`RemoveParticipant` / `DeleteRoom`）の追加を将来行う。
- **ミュート指示・降格は協調制御**: ホスト/共同ホストのミュート指示は E2EE 制御メッセージで、正直なクライアントだけが従う。
  スピーカー降格はサーバー側で役割を更新し、クライアントは状態ポーリングで新しいリスナー用 JWT に切り替えるが、
  **降格前のスピーカー JWT は有効期限(最大 12 時間)まで LiveKit 側で有効なまま**なので、改造クライアントは
  降格後も publish を続けられる。確実に声を止めるには退出させて鍵をローテーションする。
  RoomService の `UpdateParticipant` / `MutePublishedTrack` を導入すればサーバー強制にできる（残課題）。
- **状態の揮発**: ノード再起動でルームは消える（クライアントは `room_not_found` で退出）。
  LiveKit の空ルームは `empty_timeout` で消える。
- **共有 URL 参加者の席解放**: 退出ボタン・画面アンマウント時は `/leave` で共有 URL メンバーを
  削除して席を空ける。ただしタブ強制終了・クラッシュ・ネットワーク断では送れないため、
  その場合はホストが roster の「退出させる」で席を空ける必要がある（退出させたアカウントは拒否リストに入る）。
  また `/leave` は席の解放用で LiveKit トークンを失効させないため、改造クライアントは退出後も
  SFU 接続を残せる（`room.max_participants: 35` が総接続数の上限。即時切断は RoomService の将来課題）。
- **ルーム終了後の旧トークン**: 終了時にクライアントは切断し、状態ポーリングで終了を検知する。
  ルームの最大寿命(12 時間)に合わせて JWT の有効期間も 12 時間。終了直後に改造クライアントが
  接続を維持することは理論上可能だが、
  他クライアントはポーリングで終了を検知して退出し、SFU のルームも空になれば消える。
  RoomService の `DeleteRoom` を追加すれば即時削除できる。
- **ブラウザ対応**: 検証は Chrome 系（`RTCRtpScriptTransform` と `createEncodedStreams` の両方をサポート）のみ。
  Safari / Firefox は E2EE 対応差があるため対象外。Android Chrome も同じ API を持つが、バックグラウンド再生を
  含む実機確認はまだ残っている。
- **iOS の制約**: 画面ロック・バックグラウンドで音声が止まる場合がある。iOS Safari は E2EE 非対応のため
  バックグラウンド再生の対象外。
- **バックグラウンド再生の制約**: スペース参加中は自動ロックが作動しない（放置端末でもロックされないため、
  端末を離れるときはスペースを退出すること）。バックグラウンド中はブラウザにより状態ポーリングのタイマーが
  間引かれ、鍵更新・退出通知・終了の反映が遅れることがある。音声の継続はブラウザのバックグラウンド実行に
  依存し、OS の省電力設定・メモリ不足によるタブ破棄などで止まることがある。
- **フォロー限定**: 現在は「アカウント指定の招待」と「共有 URL」のみ実装。フォロワー全員への一括配布や
  フォロー関係のサーバー検証はまだ無い（アカウント ID を知っていれば招待できる）。
- **映像の負荷**: カメラは話者/ホストのみ・640×360/15fps/最大300kbpsに抑えているが、
  5 話者 × 30 リスナーが全映像を購読すると SFU の送出は最大で数十 Mbps に達しうる。
  公式ノードは音声スペースと同居しているため、カメラを多用する運用の前に負荷試験と
  帯域制限(同時カメラ数・解像度・購読制御)の追加が必要。カメラの E2EE 映像配信は
  基本実装を入れた段階で、実ブラウザでの映像暗号化・再接続の実機確認は残っている。
- **チャットの履歴・通知**: サーバーへの履歴保存はせず、接続中の参加者へのライブ配信と、
  同じタブ内の `sessionStorage` スナップショット(平文・アカウント+ルーム単位・有界)だけ。
  別タブ・別端末・後から参加した人には過去チャットは見えず、メンション・添付・既読・通知は無い。
  同じ端末のブラウザではタブが開いている間だけ履歴が平文で残る点に注意(共有端末ではタブを閉じること)。
  全ロールが送信できるため、荒らし対策はミュートではなく退出（鍵ローテーション）で行う。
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
2. **サーバー強制のミュート・降格**: LiveKit RoomService の `MutePublishedTrack` / `UpdateParticipant`
   （現在は協調制御 + 退出による鍵ローテーション）
3. **LiveKit RoomService 連携**: 終了・キック時の `RemoveParticipant` / `DeleteRoom`、サーバー側の同時接続数監視
4. **ルームの永続化**: ノード再起動をまたぐルーム・招待・共有 URL の復元（現在はメモリのみ）
5. **ホスト権限の安全な保存**: パスキーや Vault 内の暗号化保存、複数端末からの管理
6. **TURN/TLS の本番設定と負荷試験**: 5 話者 × 30 リスナーの長時間・劣化回線・再接続
7. **UI**: モバイルでの実機確認、招待履歴、通知連携、スペース告知投稿、チャットのミュート/通報、
   スケジュール/リマインダー、キャプション
8. **E2EE 詳細ログの抑制**: LiveKit のログレベル・メタデータ最小化、チャットの履歴保存が必要になった場合の設計
9. **キーラチェットの世代管理**: 現在は LiveKit 標準のラチェット + ルーム鍵差し替え。鍵更新中の
   フレーム欠落時間をさらに縮めるには、次世代鍵を事前配布して切り替えタイミングを同期する方式を検討

## 実装ファイル一覧

| ファイル | 役割 |
|---|---|
| [crates/kamelio-core/src/space.rs](../crates/kamelio-core/src/space.rs) | ルーム鍵ラップ（端末向け X25519+ML-KEM-1024 / 共有 URL 向けリンク鍵、HKDF / Camellia-256-GCM）と base64url |
| [crates/kamelio-net/src/space.rs](../crates/kamelio-net/src/space.rs) | `/space/*` API、席管理、共有 URL、挙手・役割変更・共同ホスト、LiveKit JWT 発行、ラップ文の検証・保管 |
| [ui/src-tauri/src/engine/spaces.rs](../ui/src-tauri/src/engine/spaces.rs) | `space_seal_room_key` / `space_open_room_key`、`space_seal_room_key_for_link` / `space_open_room_key_for_link` |
| [ui/src-tauri/src/lib.rs](../ui/src-tauri/src/lib.rs) / [ui/src-web/src/lib.rs](../ui/src-web/src/lib.rs) | エンジンコマンド登録（デスクトップ・WASM 共通） |
| [ui/src/spaces.ts](../ui/src/spaces.ts) | Space API クライアント、ルーム鍵・共有 URL ユーティリティ、ホスト記録 |
| [ui/src/spaceAudio.ts](../ui/src/spaceAudio.ts) | LiveKit E2EE 音声・データストリームセッション（ExternalE2EEKeyProvider + Worker、トークン再接続、ノイズ設定適用） |
| [ui/src/spaceChat.ts](../ui/src/spaceChat.ts) | スペース内チャット・リアクション・ホスト制御のペイロード検証 |
| [ui/src/spaceChatHistory.ts](../ui/src/spaceChatHistory.ts) | 同じタブ内のチャット履歴スナップショット(sessionStorage・検証・容量上限) |
| [ui/src/spaceNoise.ts](../ui/src/spaceNoise.ts) | ノイズキャンセル設定の保存と AudioWorklet プロセッサ |
| [ui/src/spaceNoiseWorklet.js](../ui/src/spaceNoiseWorklet.js) | 強めのノイズキャンセル用 AudioWorklet(ハイパス・低減・適応ゲート) |
| [ui/src/spaceMediaSession.ts](../ui/src/spaceMediaSession.ts) | バックグラウンド再生用の Media Session 登録(スペース名・ロゴ・再生/一時停止) |
| [ui/src/screens/Spaces.tsx](../ui/src/screens/Spaces.tsx) | スペースロビー |
| [ui/src/screens/SpaceRoom.tsx](../ui/src/screens/SpaceRoom.tsx) | ルーム画面（参加 URL・チャット・挙手・役割変更・ホスト/共同ホスト操作・状態ポーリング） |
| [ui/src/components/Icon.tsx](../ui/src/components/Icon.tsx) / [Sidebar.tsx](../ui/src/components/Sidebar.tsx) / [AppLayout.tsx](../ui/src/components/AppLayout.tsx) | スペースアイコンと Web 限定ナビ |
| [ui/src/App.tsx](../ui/src/App.tsx) | `/spaces`, `/spaces/:id` の遅延ロードルート |
| [deploy/livekit.yaml.example](../deploy/livekit.yaml.example) | LiveKit SFU 設定例 |
| [crates/kamelio-node/src/main.rs](../crates/kamelio-node/src/main.rs) | `--space-ws-url` / `--space-api-key` / `--space-api-secret` |
