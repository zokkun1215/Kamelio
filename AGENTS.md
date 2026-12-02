# kamelio — エージェント向けプロジェクト情報

分散 P2P E2EE SNS(Camellia-256/GCM + X25519/ML-KEM-1024 + Ed25519/ML-DSA-65
ハイブリッド)の Rust ワークスペース(11 クレート)。概要書: `docs/overview.md`、
ADR: `docs/adr/`、セキュリティレビュー: `docs/reviews/`。

## 検証コマンド(すべて警告ゼロが基準)

```
cargo check --workspace
cargo check --workspace --all-features   # Tor(arti) 含む
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                    # ベースライン 250+ 件
cargo audit                               # 依存変更時(install: cargo install cargo-audit --locked)
```

## セキュリティ不変条件(変更時に必ず守る)

- 未信頼入力(ネットワーク・CBOR デコード)経路で panic/unwrap/expect/範囲外アクセス禁止
- 秘密鍵・チェーン鍵・共有秘密は `Zeroizing` で保持。平文配列で残さない
- AEAD ノンスはメッセージ鍵から導出(鍵の一意性に由来)。ラチェット巻き戻しは
  ノンス再使用に直結するため、あらゆる状態巻き戻しを拒否する
- ハイブリッド署名は AND モード(Ed25519 と ML-DSA の両方が必須)

## 永続化規律(§15.7)

送信は「暗号化 → export_state → Vault 永続化 → ネットワーク送信」の順序を守る。
永続化前に送信すると、クラッシュ時にラチェット位置が巻き戻りメッセージ鍵が
再利用される。CLI(`crates/kamelio-cli`)が参照実装。

## 既知の設計判断事項(docs/reviews/2026-12-01-security-audit-loop.md)

- put_object は無認証(version-floor DoS は expiry キャップ 90 日で時間限定緩和)
- メールボックスの新規登録・預け入れは無認証。ノード資源は有界化済み
  (登録数 10 万・保管 1 GiB・メールボックス 32 MiB・件数あたりオーバーヘッド計上・
  期限 30 日・取得はフレーム予算内のページング)だが、シビル攻撃で上限を埋める
  ノード全体の DoS は残る。登録済み ID は回収しない(回収すると公開 ID が第三者の
  新規登録に開放され乗っ取られるため)。完全な対策(認証付き登録/PoW)は
  将来のプロトコル課題として受容済み(2026-12-01 監査ループ 2 回目)
- クライアントの相手由来状態は有界: 未関連付けセッション 16 件(LRU で追い出し、
  返信で関連付け)、参加グループ 16・名簿 32 人(鍵長検査)、既読記録 4096 件/会話、
  保留バッファ 1 MiB。スナップショットは Vault 上限(16 MiB)以内に収めて書き、
  同じ上限で読む。応答側セッションは端末リスト検証後に関連付けること
- KIKA は v2(sender_vk をトランスクリプトに束縛、v1 初期メッセージは拒否)。
  メールボックス証明は v2(要求パラメータを束縛)。いずれも v1 とは非互換
  (docs/spec/session.md, docs/spec/mailbox.md)
- 初回コンタクトの発見: ルート検証鍵を専用種別 `objkind::ROOT_KEY` で公開
  (`publish_root_key`)。アカウント ID(= key_id(root_vk))だけで
  `fetch_profile_by_account` / `fetch_device_list_by_account` が key_id 照合で
  検証を閉じる。ノードは ROOT_KEY の put を自己証明(正しい形の検証鍵かつ key = SHA-256)で
  検査し、同一内容の再公開は版に関係なく期限を延ばす(`put_immutable`)。既存エンベロープ形式は不変(旧クライアント互換)。アカウント ID は
  信頼できる経路(QR・カード)で得ること。ルート鍵ローテーション後のアカウントは対象外
- プレキー補充: `PrekeySecrets::replenish`(next_id は永続化済み)と
  `Client::ensure_prekey_stock` を使う。補充後は publish 前に永続化すること
- cargo audit の既知 3 件(rsa/crypto-bigint/libsqlite3-sys)はすべて
  arti-client 0.48(最新)の推移的依存。上流修正を追跡。詳細と露出評価は
  docs/reviews/2026-12-01-security-audit-loop.md の追記参照
- グループ制御メッセージは `handle_group_control_for_session` を使うこと
  (ヒントの手動受け渡しは取り違えリスク)

## オニオンサービスによるノード公開(2026-12 実装)

- `kamelio-node --onion <nick>`(feature `onion`)で Tor オニオンサービスとして
  公開。NAT 内・ポート開放なしで運用でき、概要書 §5/§10 の要件に適合
- arti-client 0.48 の `launch_onion_service` を使用。**必要な feature は
  `onion-service-service`(ホスト側)と `onion-service-client`(接続側)の両方**
  — 後者がないとクライアントが .onion に接続できない(アプリ側も依存)
- **RunningOnionService はドロップするとサービス停止する契約**(tor-hsservice の
  #[must_use])。受付ループのタスク内で保持し続けること。ドロップ漏れは
  「publish は成功するが接続時に Onion Service not found」という症状になる
- accept は 2 段階: RendRequest::accept() → StreamRequest の stream →
  StreamRequest::accept(Connected::new_empty()) → DataStream
- サービス鍵は arti キーストア(プラットフォームのデータディレクトリ)に
  ニックネーム単位で永続化され、再起動後もアドレスが維持される
- ディスクリプタ浸透には数十秒〜数分かかりうる。検証は
  `cargo run -p kamelio-tor --features arti --example onion_echo`
  (実 Tor 網でのホスト→接続→エコー往復。リトライあり)
- kamelio-net の `handle_conn` は `S: Read+Write+IoTimeout` にジェネリック化
  済み。Tor ストリームは `NoTimeout` ラッパーで渡す(Tor 側が独自タイムアウトを持つ)
- オニオン経路の同時ストリーム数は `kamelio_tor::tor::MAX_ONION_STREAMS`(256)で
  制限し、超過分は accept せず RESOURCELIMIT で拒否する。公開アドレスは PEX で
  誰にでも伝わるため、上限がないとスレッド・メモリ枯渇でホストのプロセス
  (アプリ埋め込みノードでは利用者のアプリ)を落とせる。ストリーム処理スレッドは
  `thread::Builder::spawn` で作る(`thread::spawn` は生成失敗で panic し、
  panic=abort のリリースビルドではプロセスごと落ちる)

### アプリ埋め込みノード(GUI ホスティング)

設定の「このアプリをノードにする」で、GUI アプリ自体がオニオンサービス
ノードになる(一般利用者の NAT 内ノード化)。設計判断:

- ホスティングはアカウントではなくマシン/インストールの属性。サブアカウント間で共有
- **告知は必ず Tor 分離回路で行う**(固定トークン `HOSTING_ISOLATION`)。
  clearnet で告知するとホスト IP と onion アドレスが結びつき匿名性が崩れる。
  CLI ノードも `--onion` 時はゴシップ全体を Tor 分離回路(`GOSSIP_ISOLATION`)で行い、
  自分の .onion は自分のピア表に入れない(clearnet の ListNodes で返ると IP と結びつく)
- ピア交換で得たアドレスは `kamelio_delivery::routable_discovered_addr` で検査し、
  ループバック・プライベート・リンクローカル・`localhost` には接続しない(悪意ある
  ノードに利用者の手元のネットワークを探らせない)。手動設定・シードは対象外
- 起動は discover_nodes サイクル内(および有効化時に別スレッド)で冪等に行い、
  受付は共有 TorRuntime 内のタスクが駆動。起動状況は `HostingStatus`
  (Tor 接続の進捗 %・公開中・失敗の分類)で UI に出す
- 停止は `launch_onion_service_stoppable` が返す `OnionService::stop()`。
  受付ループを抜けて RunningOnionService を破棄し、受付済みの接続も次の
  読み書きで終える。**ハンドルのドロップでは止まらない**(保持漏れで
  「公開されたのに繋がらない」事故を防ぐため、停止は明示呼び出しのみ)。
  トグル off で即停止、起動途中の off は起動完了時に検出して止める
- ニックネームは固定 `kamelio-app-node`(arti キーストアに鍵が残りアドレスは安定)
- **自分のノードは自分の実効ノード・配送先に入れない**(`own_node_addrs` /
  `effective_nodes(d, own)`)。入ると公開プロフィールの配送先にアカウントと
  onion が並び、ノードの稼働時間=利用者のオンライン時間が誰でも観測できる。
  自ノードのアドレスは `own-node.txt`(Vault と同じディレクトリ)に記録し、
  サービス起動前でも除外する。PEX で戻ってきた自アドレスはプローブしない

## ノード状態の永続化(journal)

- `kamelio_delivery::journal::open_node(path, now)` が追記型ジャーナルから
  `MailboxNode` を復元する。変更(登録・預け入れ・ack/delete・オブジェクト put)は
  メモリ適用後に 1 件ずつ追記し、同期は専用スレッドが 100 ms ごとにまとめて行う
  (グループコミット。リクエストごとの fsync は単一ロック下で無認証の連打に弱いため。
  代わりに応答後〜次の同期までのクラッシュで直近の変更は失われうる)。ただし
  メールボックス登録だけは同期を確かめてから応答する(失うと公開 ID が再起動後に
  空き、第三者に乗っ取られる)。待つのはノードのロックを手放した後
  (`MailboxNode::take_sync_ticket` → `SyncTicket::wait`、サーバの `handle` が行う)。
  記録に失敗した登録はメモリ上でも取り消して `PersistFailed` を返し、同期を確認
  できなければ成功と答えない。
  再生は実行時の受け入れを再現する: 上限に当たったら「そのレコードを書いた時点」で
  期限切れだったものを捨てる(期限切れのごみで生きたレコードを押し出さない)。同一内容の
  再預け入れ・再公開は期限などのメタ情報だけを記録する。起動時と肥大時
  (生存データ×2+64 MiB 超、最短 10 分間隔)に生存状態だけで書き直す。追記に失敗
  したら断片を切り詰め、次の機会に全体を書き直す。先頭マジックの無いファイルは
  上書きせず拒否し、途中で壊れたジャーナルは `*.corrupt-*` に退避してから書き直す。CLI ノードは `--state <path>`、アプリ埋め込みノードは
  Vault と同じディレクトリの `node-journal.bin`(停止・再開をまたいでノードを使い回す)
- **チャレンジ MAC 鍵と使用済みチャレンジ記録は保存しない**。鍵は起動ごとに新規生成
  なので再起動前の証明はすべて無効(リプレイ不可)。鍵を保存して記録を周期保存すると
  最後の保存以降の消費記録がクラッシュで失われ、かえってリプレイ窓ができる
- ジャーナルはケイパビリティ(HMAC 鍵)を生値で含む(Unix は 0600)。漏えい時の影響は
  暗号文の取得・削除まで(内容は E2EE)。根本対策は将来の署名方式の証明
- 再生は壊れた・途中で切れたレコードで止まり panic しない。上限(件数・容量・期限)は
  再生時にも適用する
- 公開操作は `MailboxNode::{register, deposit, ack, delete, put_object}` を使うこと
  (`node.objects.put*` を直接呼ぶとジャーナルに残らない)

## グループメッセージングの UI 統合(2026-12-03)

- エンジンコマンド: create_group/list_groups/invite_to_group/send_group_message/
  get_group_messages。グループの暗号状態はクライアントスナップショット(Vault)に
  入るため永続化規律は DM と同じ「組み立て → persist_vault → 配送」
- **招待は新メンバーにシードつき配布(roster_only=false)、既存メンバーに名簿更新
  (roster_only=true)を送る**。名簿更新を怠ると既存メンバーが新メンバーの署名を
  検証できない
- **招待された側は自分のシードを配布しないと他メンバーに検証してもらえない**。
  Invited イベントで `pending_seed_groups`(Vault 永続)にフラグを立て、
  poll 末尾の `process_pending_seed_distributions` で配布する
- 発見は `discover_peer_devices`(send_dm と共用。PeerJob に vk_bytes を持つ)
- v1 の限界(ライブラリ由来): 配布の順序逆転は処理できない。作成者のみが
  メンバー管理できる。UI からの除去・退出は未配線

## Windows/git-bash 注意

- ヒアドキュメントはファイルを途中で切ることがある。パッチは write ツールで
  スクリプトを書いて python で実行する
- バッククォートはシェルに解釈される。パッチ文字列に含めないかシングルクォートで囲む

## UI(ui/)

Tauri v2 + React + TypeScript。`ui/` で `npm run dev`(ブラウザ開発はモック駆動)、
`ui/src-tauri` は独立ワークスペース(`cargo check` はそこで)。Tauri コマンド側が
永続化規律を内包し、秘密情報はフロントの状態に残さない設計。デザインは
DESIGN.md(X 準拠のダークモードトークン)に従う。

複数アカウント: 切り替え方式(同時並行なし)。Vault は
`kamelio-vault-<hex16>.bin` でアカウントごとに分離、accounts.json が
レジストリ、active-account が最後のアクティブを記憶。切り替えは対象を
開けてから現行を手放す(パスワード誤りで現行を失わない)。作成/復元は
そのアカウントへの切り替えを兼ねる。追加後の再エクスポートは不可。

ノード自動発見(PEX)は BitTorrent 方式: プロトコルに
`AnnounceNodes`/`ListNodes` があり、ノードは有界テーブル(2048 件、
古い順に追い出し)を持ち、`--seed`/`--advertise`/`--gossip-interval` で
相互にゴシップする。クライアント(エンジン)はポーリング時に
告知+収集+プローブを行い、到達確認できたものだけを Vault の
discovered_nodes に保存する。実効ノードは手動優先で最大 16。
シードはアプリデータディレクトリの seeds.txt。偽アドレスの影響は
可用性のみ(真正性はクライアント側暗号検証で閉じる)。

メッセージングエンジンは `ui/src-tauri/src/engine.rs`。ノード設定・メールボックス
登録・識別情報公開・連絡先発見・DM 送受信・公開投稿・相互検証コードを実装済み。
受信の永続化規律は「取得 → 復号 → Vault 永続化 → ack」の順序を厳守すること
(先に ack するとクラッシュでメッセージが失われる)。アプリデータ(ノード/連絡先/
履歴/通信モード/端末リスト版)は Vault エンベロープ `[1, client_snapshot, app_data]`
内に暗号化保存(旧形式=裸スナップショットも読める)。
公開の版管理: ノードは同版の再公開を拒否するため、プロフィールは
advance_profile_version、端末リストは Vault 内で単調増加管理する。
自動再公開: 端末リストの署名期限とノード保管はともに 30 日。`republish_maybe`
(ポーリングから、別スレッドで)が識別情報を 3 日ごと、自分の投稿を 7 日ごとに
出し直す。公開は `publish_lock` で直列化し、アカウント差し替えのたびに増える
`session_gen` を照合して、途中で切り替わったら中断する(別アカウントの鍵で署名・
保存しない)。差し替え箇所では persist_lock 下で `bump_session` を client 書き換え
より前に呼ぶこと。投稿は連番 0 からのハッシュ連鎖で検証されるため、古い投稿が
1 件でも消えると以降が表示されなくなる — 期限延長は全件が対象(1 回 4096 件ずつ、
続きの位置 `post_refresh_cursor` を Vault に保存して再試行間隔ごとに続ける)。
アプリの投稿キーは確定後の連番(device_sequence + 1)で、CLI は device_sequence
(既存投稿と衝突するので変えない)。最終公開時刻は Vault に保存され、長く閉じていても起動後に追いつく。
投稿の再 put はノード側 `put_immutable`(POST も同一内容なら期限延長)に依存し、
ノードから集めた投稿は自端末鍵で検証してから置き直す。DM 経路(連絡先追加・
送信)は期限切れの端末リストを拒否する(削除済み端末への暗号化の防止)。
通信モード(§5)は CommPolicy で判定し、Tor 失敗時の clearnet
フォールバックはしない(フェイルクローズ)。
実機(Tauri)ではモックデータを一切表示しない方針。ブラウザ開発のみモック駆動。
未実装の機能(グループ・添付・端末リンク)は空状態または「準備中」表示で
正直に示す。
